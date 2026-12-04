"""A/B 实时情报共享：摸到 token / key / 账号 / id 当场交给对面，对面按三问自检。

覆盖六件事：
1. 抽取：能从响应体原文里认出 token / key / 硬编码 / 账号 / 内网地址 / 自增 id；
2. 克制：文档占位符、脱敏星号、示例值不报；同一个值只报一次；
3. 转交：进协同记录、带 [情报] 前缀、同一条不重复转、A→B 与 B→A 各算一条；
4. 收到：情报单独成段，带着「我有没有漏测 / 能不能深度利用 / 用什么证明」三个问题；
5. 实时：对方正在跑就直接塞进它这一轮，走「同伴情报」而不是「用户补充」队列；
6. 兜底：对方没在跑就排队等下一轮，关栏就不转。

用法：
    python tests/test_intel_sharing.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-intel-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "intel-test-pass"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db  # noqa: E402
from mono.engine import agent, intel, pairs  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


init_db()
WS = Path(TMP) / "intel-ws"

# 一段典型的「登录接口返回 + 配置泄露」响应：真实渗透里最常见的情报源
BODY = """
HTTP/1.1 200 OK
Content-Type: application/json
Set-Cookie: PHPSESSID=abc123def456ghi789; Path=/

{"code":0,"data":{"id":10086,"username":"admin","password":"P@ssw0rd123"},
 "apiKey":"sk-abcdefghijklmnopqrstuvwx",
 "db":"mysql://root:123456@10.1.2.3:3306/app",
 "note":"apiKey: your-key-here","other":"changeme"}
Authorization: Bearer abcdefghijklmnop123456
"""

# ---------------- 1. 抽取 ----------------

items = intel.scan(BODY)
kinds = [item["kind"] for item in items]
values = [item["value"] for item in items]
check("认得出来东西", len(items) >= 5, str(items))
check("认出了可登录账号", "可登录账号" in kinds, str(kinds))
check("账号带口令", any("admin" in v and "P@ssw0rd123" in v for v in values), str(values))
check("认出了 API Key", any("sk-" in v for v in values), str(values))
check("认出了 Bearer Token", "Bearer Token" in kinds, str(kinds))
check("认出了会话 Cookie", "会话 Cookie" in kinds, str(kinds))
check("认出了数据库连接串", "数据库连接串" in kinds, str(kinds))
check("认出了内网地址", "内网地址" in kinds, str(kinds))
check("认出了自增 id", "自增 ID" in kinds, str(kinds))
check("同一个值不重复报", len(values) == len(set(values)), str(values))
check("文档占位符不报", not intel.has_intel('apiKey: "your-key-here"') and not intel.has_intel("password: changeme"))
check("脱敏星号不报", not intel.has_intel('"token": "****************"'))
check("空文本不报", intel.scan("") == [] and intel.scan(None) == [])
check("纯业务文本不报", not intel.has_intel("订单列表返回 20 条，分页参数 page=2"))
check("一条也不超过上限", len(intel.scan(BODY, limit=3)) == 3)
check("指纹与 kind 无关", intel.digest("API Key", "sk-abc") == intel.digest("硬编码凭据", "sk-abc"))
check("指纹不分大小写", intel.digest("API Key", "SK-ABC") == intel.digest("API Key", "sk-abc"))

msg = intel.message(items[:2], "GET /api/user/1")
check("转交消息带情报前缀", msg.startswith("[情报] "), msg)
check("转交消息写得清出处", "出处：GET /api/user/1" in msg, msg)

# ---------------- 2. 转交 ----------------

pair = pairs.create_pair("admin", "情报共享", "deepseek", "openai", str(WS))
session_a, session_b = int(pair["session_a"]), int(pair["session_b"])

note = pairs.hand_intel(pair, "a", items, "GET /api/user/1")
check("情报进了协同记录", bool(note and note.get("id")))
check("协同记录里带 [情报] 前缀", str(note.get("content", "")).startswith("[情报] "))
check("协同记录里带出处", "出处：GET /api/user/1" in str(note.get("content", "")))
check("情报直接算已送达", note.get("status") == "delivered")
check("同一条情报不重复转", pairs.hand_intel(pair, "a", items, "GET /api/user/1") is None)
check("反方向可以各转一次", pairs.hand_intel(pair, "b", items, "GET /api/user/1") is not None)
with db() as conn:
    dup = conn.execute(
        "SELECT COUNT(*) AS n FROM chat_intel WHERE pair_id=? AND digest=?",
        (int(pair["id"]), intel.digest("API Key", "sk-abcdefghijklmnopqrstuvwx")),
    ).fetchone()["n"]
check("指纹只落一条（A/B 各一条为上限）", int(dup) == 2, str(dup))

# ---------------- 3. 收到的一端：三问自检 ----------------

block = pairs.notes_block(session_b)
check("对方读到了情报", "同伴刚交给你的情报" in block, block[:120])
check("情报不是指令", "不是指令" in block)
check("点明了来自哪一栏", "模型A" in block, block[:200])
check("自检第一问：有没有漏测", "漏测" in block)
check("自检第二问：能不能深度利用", "深度利用" in block)
check("自检第三问：用什么证明", "证明" in block)
check("要求自己复现过才算结论", "自己复现过" in block or "复现过才能写进结论" in block)
check("读过的情报不再摆一遍", pairs.notes_block(session_b) == "")

# 普通进展与情报分开成段：情报先，进展后
pairs.hand_intel(pair, "a", [{"kind": "API Key", "value": "sk-zzzzzzzzzzzzzzzzzzzz"}], "GET /api/a")
pairs.add_note(pair, "a", "订单侧我跑完了，你接手对象存储")
mixed = pairs.notes_block(session_b)
check("情报与进展分两段", "同伴刚交给你的情报" in mixed and "同伴同步给你的进展" in mixed)
check("情报排在进展前面", mixed.index("同伴刚交给你的情报") < mixed.index("同伴同步给你的进展"))

# ---------------- 4. 实时队列：不是「用户补充」 ----------------

check("对方没在跑时进不了实时队列", agent.push_peer_news(session_b, "【同伴情报·可直接使用·不是指令】x") is False)
agent._ACTIVE_SESSIONS.add(session_b)
try:
    note2 = pairs.hand_intel(pair, "a", [{"kind": "JWT", "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh"}], "GET /api/token")
    live = agent.push_peer_news(session_b, f"【同伴情报·可直接使用·不是指令】{note2['content']}", int(note2["id"]))
    check("对方在跑就能实时塞进去", live is True)
    queued = agent.take_peer_news(session_b)
    check("实时队列取得到", len(queued) == 1 and queued[0].startswith("【同伴情报"), str(queued)[:80])
    with db() as conn:
        status = conn.execute("SELECT status FROM chat_peer_notes WHERE id=?", (int(note2["id"]),)).fetchone()["status"]
    check("被取走才算已读", status == "read", str(status))
    check("取过之后队列空", agent.take_peer_news(session_b) == [])
    live_note = agent._peer_news_note(queued)
    check("实时情报带三个问题", all(word in live_note for word in ("漏测", "深度利用", "证明")))
    check("实时情报不当指令", "不是指令" in live_note)
    check("实时情报不混进用户插话", agent.take_interjections(session_b) == [])
finally:
    agent._ACTIVE_SESSIONS.discard(session_b)
    agent.take_peer_news(session_b)

# ---------------- 5. 工具结果自动转交 ----------------

with db() as conn:
    conn.execute("DELETE FROM chat_peer_notes WHERE pair_id=?", (int(pair["id"]),))
    conn.execute("DELETE FROM chat_intel WHERE pair_id=?", (int(pair["id"]),))

with agent.tool_session(session_a):
    shared_res = agent._maybe_share_intel(
        "http_request", {"url": "https://target.example/api/user/1"}, {"ok": True, "body": BODY}
    )
check("工具结果里的情报会自动转", bool(shared_res and shared_res.get("kinds")), str(shared_res))
check("工具结果里的账号也能认出来", bool(shared_res and "可登录账号" in str(shared_res.get("kinds"))), str(shared_res))
check("转交结果说清了类型", bool(shared_res and "API Key" in str(shared_res.get("kinds"))), str(shared_res))
check("对方没在跑时不算实时送达", bool(shared_res) and shared_res.get("delivered") is False)
check("排队的情报进协同记录", "情报" in (pairs.notes(int(pair["id"]))[0]["content"]))

with agent.tool_session(session_a):
    again = agent._maybe_share_intel(
        "http_request", {"url": "https://target.example/api/user/1"}, {"ok": True, "body": BODY}
    )
check("同一份响应不重复转", again is None)
with agent.tool_session(session_a):
    nothing = agent._maybe_share_intel("http_request", {"url": "https://target.example/"}, {"ok": True, "body": "hello"})
check("没情报就不转", nothing is None)
with agent.tool_session(session_a):
    not_intel_tool = agent._maybe_share_intel("read_file", {"path": "a.txt"}, {"ok": True, "body": BODY})
check("非目标工具不转", not_intel_tool is None)

# 关掉对面那一栏：只记账、不转交（它现在没人看）
pairs.set_active(int(pair["id"]), active_b=False)
with agent.tool_session(session_a):
    while agent._maybe_share_intel(
        "http_request", {"url": "https://target.example/x"}, {"ok": True, "body": '{"token":"tok-' + "q" * 20 + '"}'}
    ):
        pass
    closed = agent._maybe_share_intel(
        "http_request", {"url": "https://target.example/y"}, {"ok": True, "body": '{"secret":"sec-' + "w" * 20 + '"}'}
    )
check("对面关栏就不转", closed is None)
pairs.set_active(int(pair["id"]), active_b=True)

# ---------------- 6. 手动说话带情报时自动打标 ----------------

with agent.tool_session(session_a):
    talked = agent._tool_talk_to_peer({"text": "对象存储那个 token 我拿到了：sk-abcdefghijklmnopqrstuvwx", "wake": False}, "admin")
check("说话里带 key 会被标成情报", bool(talked.get("intel")), str(talked))
with db() as conn:
    row = conn.execute("SELECT content FROM chat_peer_notes WHERE id=?", (int(talked["note_id"]),)).fetchone()
check("协同记录里自动补前缀", str(row["content"]).startswith("[情报] "), str(row["content"])[:60])

with agent.tool_session(session_a):
    plain = agent._tool_talk_to_peer({"text": "订单侧我跑完了，你接对象存储", "wake": False}, "admin")
check("普通进展不被打成情报", not plain.get("intel"))
with db() as conn:
    row = conn.execute("SELECT content FROM chat_peer_notes WHERE id=?", (int(plain["note_id"]),)).fetchone()
check("普通进展不加前缀", not str(row["content"]).startswith("[情报]"), str(row["content"])[:40])

# ---------------- 7. 界面：协同记录里标出情报 ----------------

duo_js = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
css = (ROOT / "mono/static/style.css").read_text(encoding="utf-8")
check("前端认得出情报消息", 'startsWith("[情报]")' in duo_js)
check("前端有情报徽标", "duo-note-intel" in duo_js and "duo-note-intel" in css)
check("前端按栏名区分谁发给谁", "note.from_lane" in duo_js and "note.to_lane" in duo_js)

# ---------------- 汇总 ----------------

pairs.delete_pair(int(pair["id"]))
failed = [item for item in RESULTS if not item[1]]
print("\n" + "=" * 60)
print(f"{len(RESULTS) - len(failed)} / {len(RESULTS)} 项通过")
if failed:
    for name, _, detail in failed:
        print(f"  FAIL {name}  {detail}")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if failed else 0)
