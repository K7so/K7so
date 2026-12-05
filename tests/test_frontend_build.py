"""前端版本号测试：改文件就该换 URL，页面不该再被旧缓存卡住。

用法：
    python tests/test_frontend_build.py
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-build-")
os.environ["K7so_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

import mono.main as main_mod  # noqa: E402
from mono.config import APP_VERSION  # noqa: E402
from mono.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def main() -> int:
    client = TestClient(app)
    home = client.get("/")
    html = home.text

    check("首页能打开", home.status_code == 200, str(home.status_code))
    check("首页没有残留占位符", "__BUILD__" not in html and "__VERSION__" not in html)

    builds = set(re.findall(r"\?v=([0-9a-f]{6,})", html))
    check("三个静态资源用同一个构建号", len(builds) == 1, str(builds))
    build = builds.pop() if builds else ""

    health = client.get("/api/health").json()
    check("健康接口带构建号", bool(health.get("build")), str(health))
    check("健康接口与首页构建号一致", health.get("build") == build, f"{health.get('build')} != {build}")
    check("健康接口版本号是当前版本", health.get("version") == APP_VERSION, str(health.get("version")))

    check("首页版本号已注入", f"v{APP_VERSION}" in html)
    check("登录页版本号不再是写死的 3.7.12", "v3.7.12" not in html)

    check("首页禁止缓存", "no-store" in home.headers.get("cache-control", "").lower(),
          home.headers.get("cache-control", ""))
    css = client.get("/static/style.css")
    check("静态资源要求回源校验", "no-cache" in css.headers.get("cache-control", "").lower(),
          css.headers.get("cache-control", ""))

    # 构建号必须随内容变：换到临时目录，改一个字就得换一个号
    fake = Path(TMP) / "static"
    fake.mkdir(parents=True, exist_ok=True)
    for name in main_mod.FRONTEND_FILES:
        (fake / name).write_text("base", encoding="utf-8")
    old_dir = main_mod.STATIC_DIR
    try:
        main_mod.STATIC_DIR = fake
        first = main_mod.frontend_build()
        again = main_mod.frontend_build()
        check("同样的文件算出同样的构建号", first == again, f"{first} != {again}")
        (fake / "duo.js").write_text("base changed", encoding="utf-8")
        second = main_mod.frontend_build()
        check("改一个文件就换构建号", second != first, f"{first} -> {second}")
    finally:
        main_mod.STATIC_DIR = old_dir

    failed = [r for r in RESULTS if not r[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    for name, _, detail in failed:
        print(f"  FAILED: {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
