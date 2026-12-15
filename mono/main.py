from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json

from fastapi import Depends, FastAPI, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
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


# 接口里「编号 / 数量」一律是整数。前端偶尔会把空值、undefined / NaN 序列化出来的 null，
# 或者用户误填的域名、文字塞进路径 / 查询 / body 的整数字段，Pydantic 就抛 422，
# detail 是一串英文：Input should be a valid integer, unable to parse string as an integer。
# 用户看到这行字既不知道哪里错了，也不知道下一步做什么——这里统一翻成能照着办的中文。
_FIELD_LABELS = {
    "session_id": "会话编号",
    "pair_id": "协同会话编号",
    "module_id": "资产模块编号",
    "scan_id": "测试任务编号",
    "finding_id": "漏洞编号",
    "kit_id": "工具编号",
    "run_id": "运行编号",
    "report_id": "报告编号",
    "space_id": "记忆空间编号",
    "left": "左边模块",
    "right": "右边模块",
    "memory": "记忆空间",
    "memory_a": "模型A的记忆",
    "memory_b": "模型B的记忆",
    "asset_ids": "资产编号",
    "criticality": "重要程度（1-5）",
    "max_concurrency": "最大并发数",
    "request_timeout": "请求超时（秒）",
    "request_gap": "请求间隔（秒）",
    "limit": "条数上限",
    "offset": "偏移量",
    "approve": "是否同意",
    "enabled": "是否开启",
}

_NUMBER_ERROR_HINTS = (
    "int_", "float_", "decimal_", "finite_number", "greater_than", "less_than", "multiple_of",
)


def _brief_value(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        try:
            text = json.dumps(list(value) if isinstance(value, (set, tuple)) else value, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(value)
    else:
        text = str(value)
    text = " ".join(text.split())
    return text if len(text) <= 48 else text[:45] + "…"


def explain_validation_error(exc: RequestValidationError) -> str:
    """把 Pydantic 的英文校验报错翻成用户能照着办的中文（最多说三条）。"""
    parts: list[str] = []
    for err in (exc.errors() or [])[:3]:
        loc = [
            str(item) for item in (err.get("loc") or [])
            if item not in ("body", "query", "path", "header", "cookie")
        ]
        field = ".".join(loc) or "请求参数"
        label = _FIELD_LABELS.get(field.split(".")[-1], field)
        kind = str(err.get("type") or "")
        shown = _brief_value(err.get("input"))
        if kind == "missing":
            parts.append(f"缺少必填的「{label}」")
        elif kind.startswith(_NUMBER_ERROR_HINTS) or "integer" in kind:
            if shown:
                parts.append(f"「{label}」需要是数字，收到的是「{shown}」")
            else:
                parts.append(f"「{label}」需要是数字，现在是空的")
        elif kind.startswith(("string_", "list_", "dict_", "too_")) or kind in ("literal_error", "enum", "bool_parsing"):
            parts.append(f"「{label}」的取值不合规" + (f"（收到「{shown}」）" if shown else ""))
        else:
            parts.append(f"「{label}」格式不对" + (f"（收到「{shown}」）" if shown else ""))
    head = "；".join(dict.fromkeys(parts)) or "请求参数格式不对"
    return (
        f"{head}。编号、数量这类参数只收整数，不能填域名或文字；"
        "如果是在填写要测试的目标，请写在对话输入框或「手动目标」文本框里。"
        "刷新页面后重发一次通常就能恢复。"
    )


async def on_validation_error(request, exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": explain_validation_error(exc)})


app = FastAPI(
    title=f"{APP_NAME} {APP_SUBTITLE}",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.add_exception_handler(RequestValidationError, on_validation_error)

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
