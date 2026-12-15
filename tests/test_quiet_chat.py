"""预览回归：任务完成后不再空转轮询、往上翻记录不被拽回底部、问答轮不被拖进渗透流程。

用法：
    python tests/test_quiet_chat.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mono.engine import intent as intent_engine  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    app = read("mono/static/app.js")
    duo = read("mono/static/duo.js")
    html = read("mono/static/index.html")
    agent = read("mono/engine/agent.py")
    chat = read("mono/api/chat.py")
    intent = read("mono/engine/intent.py")

    # 一、问答轮：明确只要文字、不让调工具，句子里带「测试」也不能被判成整体评估
    ask_chat = [
        "不要调用任何工具，也不要输出思考过程，只输出 40 行：第N行：这是用于测试滚动显示的占位文字（N 从 1 到 40）",
        "不要调用任何工具，只输出 40 行：第N行：双栏滚动测试占位文字（N 从 1 到 40）",
        "只回答一句：收到。不要调用任何工具",
    ]
    for text in ask_chat:
        got = intent_engine.classify(text)["kind"]
        check(f"问答轮分类 → chat：{text[:18]}", got == "chat", got)
    # 原来的整体测试 / 定向仍按原样
    check("整体测试仍判 sweep", intent_engine.classify("把这个站全面测一遍")["kind"] == "sweep")
    check("定向漏洞链仍判 focus", intent_engine.classify("给我 https://t.example/a/b 的完整漏洞链")["kind"] == "focus")
    check("意图模块有问答专用规则", "CHAT_ONLY_RE" in intent)

    # 二、引擎侧：问答轮不拿能力台账压它继续测 / 收尾推回
    check("引擎区分问答轮", "chat_turn = (not asking) and bool(plan.get(\"chat_only\"))" in agent)
    check("问答轮不按台账算预算", "if asking or focused or chat_turn:" in agent)
    check("问答轮不摆台账", "if not asking and not focused and not chat_turn:" in agent)
    check("问答轮收尾不推回", "ledger_gate = bool(coverage.selected_keys()) and not focused and not chat_turn" in agent
          and "if chat_turn:\n            return \"\"" in agent)

    # 三、自动继续：问答轮答完就停，不再一节节发「继续」烧接口
    check("自动继续对问答轮直接收口", "if task_plan.get(\"chat_only\"):\n            return" in chat)

    # 四、双栏轮询：有活才查，闲着停掉；离开页面也停
    check("双栏有轮询停止函数", "function duoStopPolling(" in duo)
    check("双栏有按需启动", "function duoEnsurePolling(" in duo)
    check("双栏空闲停轮询", "DUO_POLL_IDLE_LIMIT" in duo and "duoStopPolling();" in duo)
    check("离开对话页停轮询", "if (page !== \"chat\" && typeof duoStopPolling === \"function\") duoStopPolling();" in app)
    check("单会话页隐藏双栏时停轮询", "if (typeof duoStopPolling === \"function\") duoStopPolling();" in duo)
    check("旧的每 1.5 秒无条件轮询已移除", "if (!DUO.timer) DUO.timer = setInterval(duoPollNotes, 1500);" not in duo)

    # 五、漏洞页：内容没变就放缓并停掉 2 秒轮询
    check("漏洞页空闲放缓函数存在", "function findingsWatchIdle(" in app)
    check("漏洞页空闲停止阈值存在", "FINDINGS_IDLE_LIMIT" in app and "FINDINGS_IDLE_MS" in app)

    # 六、滚动：双栏有 scroll 监听维护 pinned；事件不再强制拽底
    check("双栏消息区监听滚动", "msgBox.dataset.pinBound" in duo)
    check("双栏关键节点不强制拽底", "if (text && progressIsKey(level, text) && lane.pinned !== false)" in duo)
    check("双栏自动继续不强制拽底", "if (lane.pinned !== false) {\n      anchor = \"bottom\";\n      lane.pinned = true;\n    }" in duo)
    check("单栏关键节点不强制拽底", "if (isKey && state.chatPinned !== false)" in app)
    check("单栏寻找事件也不强制拽底", "if (state.chatPinned !== false) {\n      anchor = \"bottom\";\n      state.chatPinned = true;\n    }" in app)
    check("协同记录面板保留用户滚动位置", "DUO.notesPinned" in duo and "if (DUO.notesPinned !== false) list.scrollTop = list.scrollHeight;" in duo)

    # 七、渗透测试页补齐（以前「全部 →」/建完扫描 navigate('scans') 会变成空白页）
    check("渗透测试页面存在", 'id="page-scans"' in html and 'id="scan-table"' in html)
    check("导航到 scans 会加载列表", 'if (page === "scans") await loadScans();' in app)
    check("扫描页新建按钮已绑定", '$("#scan-new")?.addEventListener("click", openNewScanModal);' in app)
    check("已结束的扫描不再挂 SSE", 'if (["queued", "running"].includes(String(detail.status || ""))) startStream(scanId);' in app)

    bad = [name for name, ok, _ in RESULTS if not ok]
    print()
    print("=" * 56)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(bad)} 项，失败 {len(bad)} 项")
    for name in bad:
        print("  FAILED:", name)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
