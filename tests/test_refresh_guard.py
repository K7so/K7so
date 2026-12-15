"""界面「一直在刷新」的行为锁：内容没变就不许重建 DOM。

要守住的不变量：
1. 「思考中…」那行字带秒数、每秒都在变，**不能**进内容指纹——
   进了指纹，界面就每秒把整个消息区清空重建一次，
   滚动位置、选区、焦点全丢，用户看到的就是「一直在闪、一直没进展」；
2. 消息一条都没变时，判定必须报「没变」，前端据此整段跳过；
3. 只有最后一条在长（流式输出）时，判定必须精确指向那一条，
   前端据此只补那一条气泡；
4. 结构变了（条数对不上）必须如实报「全变了」；
5. 判定必须放在构建 HTML **之前**：内容没变时连 Markdown 都不用重新解析；
6. 真正跑一遍 duo.js / app.js 里的原函数（Node 跑），不是只看源码长相。

用法：
    python tests/test_refresh_guard.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "mono" / "static"

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


duo_src = (STATIC / "duo.js").read_text(encoding="utf-8")
app_src = (STATIC / "app.js").read_text(encoding="utf-8")

# ---------------- 1. 「思考中…」那行不进指纹 ----------------
# 这是「一直在刷新」的总开关：只要它在指纹里，界面就每秒重建一次。

check("duo：指纹函数不再收 typing 参数",
      "function duoMessageSigs(messages, firstShown)" in duo_src
      and "function duoContentSig" not in duo_src, "")
check("duo：指纹里不拼「思考中」那行字",
      "sig += `|${duoTypingText(lane) || \"\"}`" not in duo_src, "")
check("duo：那行字单独更新，不重建消息区",
      "function duoRefreshTyping(key, lane, box)" in duo_src
      and "label.textContent = text" in duo_src, "")
check("chat：指纹函数不再收 typing 参数",
      "function chatMessageSigs(messages, firstShown, pendingQuestions)" in app_src
      and "function chatContentSig" not in app_src, "")
check("chat：指纹里不拼「思考中」那行字",
      "sig += `|${typing || \"\"}`" not in app_src, "")
check("chat：那行字有独立更新函数",
      "function chatRefreshTyping()" in app_src
      and 'node.querySelector(".typing-base")' in app_src, "")
check("chat：基文案单独包一层 span，能就地替换",
      'class="typing-base"' in app_src, "")

# ---------------- 2. 指纹改成逐条数组，能比出「哪一条变了」 ----------------

check("duo：逐条指纹函数在",
      "function duoMessageSigs(messages, firstShown)" in duo_src, "")
check("duo：差异比对函数在",
      "function duoDiffSigs(oldSigs, newSigs)" in duo_src, "")
check("chat：逐条指纹函数在",
      "function chatMessageSigs(messages, firstShown, pendingQuestions)" in app_src, "")
check("chat：差异比对函数在",
      "function chatDiffSigs(oldSigs, newSigs)" in app_src, "")
check("差异比对如实报「全变了」",
      duo_src.count('return "all"') >= 1 and app_src.count('return "all"') >= 1, "")

# ---------------- 3. 判定在构建 HTML 之前 ----------------
# 顺序反了的话，内容没变时照样要把整屏 Markdown 重新解析一遍，白白卡一次。

duo_render = duo_src[duo_src.index("function duoRender(key, anchor)"):]
duo_render = duo_render[:duo_render.index("\nfunction ")]
check("duo：先判定再拼 HTML",
      duo_render.index("const changed = duoDiffSigs") < duo_render.index("const parts = shown.map"),
      "")
check("duo：没变就直接跳过，不碰 DOM",
      "if (changed === null && box.childElementCount)" in duo_render
      and "duoRefreshTyping(key, lane, box);" in duo_render, "")
check("duo：流式尾巴只补那一条气泡",
      "changed[0] === msgSigs.length - 1" in duo_render and "duoPaint(key)" in duo_render, "")

chat_render = app_src[app_src.index("function renderChatMessages(anchor)"):]
chat_render = chat_render[:chat_render.index("\nfunction ")]
check("chat：先判定再拼 HTML",
      chat_render.index("const changed = chatDiffSigs") < chat_render.index("const parts = shown.map"),
      "")
check("chat：没变就直接跳过，不碰 DOM",
      "if (changed === null && box.childElementCount)" in chat_render
      and "chatRefreshTyping();" in chat_render, "")
check("chat：流式尾巴只补那一条气泡",
      "changed[0] === msgSigs.length - 1" in chat_render and "paintStreamingBubble()" in chat_render, "")

# ---------------- 4. 增量绘制函数会报告成败 ----------------
# 报告不了成败，调用方就没法决定「就地补」还是「整块重画」，
# 很容易退化成每次都整块重画——那等于白改。

check("duo：duoPaint 返回成败",
      "function duoPaint(key)" in duo_src
      and "if (!bubble) return false;" in duo_src
      and "  return true;\n}" in duo_src, "")
check("duo：补不了时由调用方整块重画",
      "if (!duoPaint(key)) duoRender(key, \"bottom\");" in duo_src, "")
check("chat：paintStreamingBubble 返回成败",
      "function paintStreamingBubble()" in app_src
      and "if (!bubble || !bubble.classList.contains(\"streaming\")) return false;" in app_src, "")
check("chat：补不了时由调用方整块重画",
      "if (!paintStreamingBubble()) renderChatMessages(state.chatPinned !== false ? \"bottom\" : \"\");" in app_src, "")

# ---------------- 5. 复位点一个都不能漏 ----------------
# 换了会话、换了组、重新拉数据之后，指纹必须清空，
# 否则新内容会被当成「没变」而不显示——那是另一种「界面不工作」。

check("duo：lane 初始化有指纹槽", "msgSigs: null," in duo_src, "")
check("duo：换组/重载时清空指纹",
      duo_src.count("lane.msgSigs = null;") >= 4,
      str(duo_src.count("lane.msgSigs = null;")))
check("chat：state 初始化有指纹槽", "chatMsgSigs: null," in app_src, "")
check("chat：换会话/新会话时清空指纹",
      app_src.count("state.chatMsgSigs = null;") >= 4,
      str(app_src.count("state.chatMsgSigs = null;")))
check("旧指纹字段已经清干净",
      "lane.sig" not in duo_src and "state.chatSig" not in app_src
      and "chatContentSig" not in app_src and "duoContentSig" not in duo_src, "")

# ---------------- 6. 真跑一遍原函数（Node） ----------------
# 光看源码长相不够：语义对不对（比如「没变」到底返回什么）得跑一遍才算数。

node = shutil.which("node") or shutil.which("nodejs")
if not node:
    print("SKIP  没装 node，跑不了行为测试（源码断言仍然有效）")
else:
    proc = subprocess.run(
        [node, str(ROOT / "tests" / "js_refresh_guard.test.js")],
        capture_output=True, text=True, timeout=120,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    for line in out.splitlines():
        if line.startswith("PASS  ") or line.startswith("FAIL  ") or line.startswith("SKIP  "):
            print(line)
    check("Node 行为测试全通过", proc.returncode == 0, out[-800:])

# ---------------- 汇总 ----------------

failed = [item for item in RESULTS if not item[1]]
print()
print("=" * 60)
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
for name, ok, detail in failed:
    print(f"  FAILED: {name}  [{detail}]")
raise SystemExit(1 if failed else 0)
