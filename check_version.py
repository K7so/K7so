"""一行确认手里这份源码是不是当前版本。

    python check_version.py

只用标准库，不装依赖、不启动服务也能跑。它做四件事：
1) 读出 mono/config.py 里的 APP_VERSION；
2) 按 mono/main.py 同样的算法（四个静态文件内容 md5 取前 10 位）现算构建号；
3) 检查关键标记是否都在、旧版残留是否已清掉；
4) 给出结论：这份源码是不是 v3.7.30。
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "mono" / "static"
FILES = ("app.js", "duo.js", "style.css", "index.html")
# 打包时的构建号；源码又改过就会不一致，这时候以现算的为准
EXPECTED_VERSION = "3.7.31"
EXPECTED_BUILD = "f8c6972f54"

MARKS = [
    ("重大发现卡的级别模板", "mono/static/app.js", "const FINDING_CARD_SUB = {"),
    ("卡片副行的类名", "mono/static/app.js", 'class="chat-finding-sub"'),
    ("卡片标题样式", "mono/static/style.css", ".chat-msg.progress.highlight .chat-finding-head {"),
    ("台账推回硬上限", "mono/engine/agent.py", "MAX_LEDGER_PUSHES = 80"),
    ("攻击特征识别", "mono/engine/shell.py", "def aggressive_marker("),
    ("WAF 连续被拦计数", "mono/engine/shell.py", "_HOST_STRIKES"),
    ("限速跨线程加锁", "mono/engine/shell.py", "_PACE_LOCK = threading.Lock()"),
    ("敏感路径放大间隔", "mono/engine/checks.py", "SENSITIVE_PATH_FACTOR = 4.0"),
    ("思考中文案过期回落", "mono/static/duo.js", "DUO_TYPING_STALE_MS"),
    ("下发后的宽限期", "mono/static/duo.js", "DUO_RUN_GRACE_MS"),
    ("没勾的能力不测", "mono/engine/capabilities.py", "明确关掉"),
    ("轮询不掐断正在跑的流", "mono/static/duo.js", "key === DUO.tab && !lane.ctrl) duoAttach(key)"),
    ("预算取值有兜底", "mono/api/chat.py", "def _budget_of("),
    ("模型设置弹窗有入口", "mono/static/duo.js", "duo-${key}-more"),
    ("完整设置按钮在页面上", "mono/static/index.html", 'id="duo-a-more"'),
]
GONE = [
    ("旧的「详情见左侧漏洞结果」", "mono/static/app.js", "详情见左侧"),
    ("旧的漏洞卡样式块", "mono/static/style.css", ".chat-finding.hit-critical"),
    ("旧的单模型空态文案", "mono/static/duo.js", "不会产生对话"),
    ("旧的轮询无条件挂流", "mono/static/duo.js", "if (running && key === DUO.tab) duoAttach(key)"),
]


def read(rel: str) -> str:
    try:
        return (ROOT / rel).read_text(encoding="utf-8")
    except OSError:
        return ""


def version_of() -> str:
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', read("mono/config.py"))
    return m.group(1) if m else "?"


def build_of() -> str:
    digest = hashlib.md5()
    for name in FILES:
        path = STATIC / name
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(name.encode())
    return digest.hexdigest()[:10]


def main() -> int:
    version = version_of()
    build = build_of()
    print(f"目录      {ROOT}")
    print(f"版本      {version}")
    print(f"构建号    {build}（打包时 {EXPECTED_BUILD}）")
    print()
    ok = True
    for label, rel, needle in MARKS:
        hit = needle in read(rel)
        ok = ok and hit
        print(f"{'有' if hit else '缺'}  {label}  [{rel}]")
    for label, rel, needle in GONE:
        hit = needle in read(rel)
        ok = ok and not hit
        print(f"{'仍残留' if hit else '已清掉'}  {label}  [{rel}]")
    print()
    same_version = version == EXPECTED_VERSION
    print(f"{'一致' if same_version else '不一致'}  版本号（期望 {EXPECTED_VERSION}，实际 {version}）")
    if build != EXPECTED_BUILD:
        print("说明：构建号与打包时不同，通常是源码在打包后又改过；以现算的为准即可。")
    verdict = ok and same_version
    print()
    print("结论：这份源码是新的（v3.7.31，轮询不再掐断正在跑的流 + 状态接口兜底 + 模型设置弹窗有入口）" if verdict
          else "结论：这份源码不是最新版，或者只解压了一部分文件")
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
