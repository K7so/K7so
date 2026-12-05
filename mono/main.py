from __future__ import annotations

import asyncio
import contextlib
import hashlib

from fastapi import Depends, FastAPI, Response
from fastapi.staticfiles import StaticFiles

from .api import (
    asset_modules,
    assets,
    auth,
    capabilities,
    chat,
    connectors,
    dashboard,
    findings,
    kits,
    memory,
    reports,
    scans,
    settings,
)
from .api.deps import get_current_user
from .config import APP_NAME, APP_SUBTITLE, APP_VERSION, STATIC_DIR
from .db import db, init_db
from .engine.scanner import scan_worker


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with db() as conn:
        conn.execute(
            "UPDATE scans SET status='failed', stage='服务重启中断', finished_at=datetime('now','localtime') "
            "WHERE status='running'"
        )
    workers = [asyncio.create_task(scan_worker()) for _ in range(2)]
    # 重启后把被打断的自动继续接回来：勾了能力还没验完的会话自己接着跑，
    # 不然用户看到的永远是「测到一半它自己停了」
    resume = asyncio.create_task(chat.resume_interrupted())
    try:
        yield
    finally:
        for worker in workers + [resume]:
            worker.cancel()
        await asyncio.gather(*workers, resume, return_exceptions=True)


app = FastAPI(
    title=f"{APP_NAME} {APP_SUBTITLE}",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.include_router(auth.router)

for module in (
    dashboard, chat, assets, asset_modules, kits, scans, findings,
    connectors, capabilities, reports, settings, memory,
):
    app.include_router(module.router, dependencies=[Depends(get_current_user)])

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


FRONTEND_FILES = ("app.js", "duo.js", "style.css", "index.html")


def frontend_build() -> str:
    """按静态文件的「内容」算版本号。

    以前是手写 v=20261205c，改完文件忘了改这个串，浏览器就一直用缓存里的旧脚本，
    界面和代码对不上。改成每次请求现算：任何一个文件变了，资源 URL 立刻跟着变，
    不可能再出现「代码是新的、页面是旧的」。
    """
    digest = hashlib.md5()
    for name in FRONTEND_FILES:
        path = STATIC_DIR / name
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(name.encode())
    return digest.hexdigest()[:10]


@app.middleware("http")
async def revalidate_frontend(request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path == "/":
        # 入口页不进缓存：拿到的一定是带最新 __BUILD__ 的那份
        response.headers["Cache-Control"] = "no-store, must-revalidate"
    elif path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


@app.get("/")
async def index():
    build = frontend_build()
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    html = html.replace("__BUILD__", build).replace("__VERSION__", APP_VERSION)
    return Response(content=html, media_type="text/html; charset=utf-8")


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.get("/api/health")
async def health():
    return {"ok": True, "name": APP_NAME, "version": APP_VERSION, "build": frontend_build()}
