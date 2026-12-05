"""栏头「当前测试」不能一重启就忘：域名要落库，重启后还认得出来。

用法：
    python tests/test_domain_memory.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-domain-")
os.environ["K7so_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso  # noqa: E402
from mono.engine import agent as engine  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def fake_restart(*session_ids: int) -> None:
    """把进程内缓存清掉，等价于服务重启（库还在）。"""
    for sid in session_ids:
        for bucket in (engine._ROUND_DOMAINS, engine._SESSION_DOMAINS, engine._LANE_TARGETS):
            bucket.pop(sid, None)
        engine._DOMAIN_HYDRATED.discard(sid)


init_db()

with db() as conn:
    ts = now_iso()
    for sid, title in ((1, "任务里点名的"), (2, "只在对话里出现"), (3, "干净会话")):
        conn.execute(
            "INSERT INTO chat_sessions (id, title, username, created_at, updated_at) VALUES (?,?,'admin',?,?)",
            (sid, title, ts, ts),
        )
    conn.execute(
        "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (1,'user','整体测一下 https://oa.example.com/portal',?)",
        (ts,),
    )
    conn.execute(
        "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (2,'user','目标换成 shop.example.net 这个站',?)",
        (ts,),
    )

# 1) 下发时点名 → 立刻显示，并落库
found = engine.declare_targets(1, "整体测一下 https://oa.example.com/portal")
check("下发就认出域名", found == ["oa.example.com"], str(found))
check("栏头立刻显示", engine.current_domain(1) == "oa.example.com", engine.current_domain(1))
with db() as conn:
    rows = conn.execute("SELECT host, kind FROM chat_domains WHERE session_id=1").fetchall()
check("域名写进了库", [(r["host"], r["kind"]) for r in rows] == [("oa.example.com", "target")], str(rows))

# 2) 重启后仍认得
fake_restart(1)
check("重启后当前域名还在", engine.current_domain(1) == "oa.example.com", engine.current_domain(1))
check("重启后域名清单还在", engine.domains_of(1) == ["oa.example.com"], str(engine.domains_of(1)))

# 3) 真实发包的域名也落库，重启后排在后面（= 正在打的）
engine._TOOL_SESSION.set(1)
try:
    engine._note_domain("https://api.example.com/v1/users")
finally:
    engine._TOOL_SESSION.set(0)
check("发包后切到正在打的那个", engine.current_domain(1) == "api.example.com", engine.current_domain(1))
fake_restart(1)
check("发包域名重启后也还在", engine.current_domain(1) == "api.example.com", engine.current_domain(1))
with db() as conn:
    kinds = {r["host"]: r["kind"] for r in conn.execute("SELECT host, kind FROM chat_domains WHERE session_id=1")}
check("两类来源都记了", kinds.get("api.example.com") == "packet" and kinds.get("oa.example.com") == "target", str(kinds))

# 4) 老会话库里没有记录：从对话里认出来，至少不显示「—」
check("没有落库记录时从对话兜底", engine.current_domain(2) == "shop.example.net", engine.current_domain(2))
check("从对话兜底也只认自己那一栏", engine.domains_of(3) == [], str(engine.domains_of(3)))
check("干净会话仍然是空", engine.current_domain(3) == "", engine.current_domain(3))

# 5) 回捞只查一次库：第二次直接用内存（先清内存，模拟重启后第一次被问到）
engine._SESSION_DOMAINS.pop(2, None)
engine._DOMAIN_HYDRATED.discard(2)
check("内存空了会从库/对话回捞", engine.current_domain(2) == "shop.example.net", engine.current_domain(2))
check("回捞标记落下了", 2 in engine._DOMAIN_HYDRATED)
with db() as conn:
    conn.execute("UPDATE chat_messages SET content='彻底换成别的站' WHERE session_id=2")
check("回捞后不再反复读库改口", engine.current_domain(2) == "shop.example.net", engine.current_domain(2))

# 6) 会话删除后缓存一并清掉
engine.forget_session_findings(1)
check("删会话时域名缓存一起清", 1 not in engine._SESSION_DOMAINS and 1 not in engine._DOMAIN_HYDRATED)

failed = [r for r in RESULTS if not r[1]]
print("\n" + "=" * 60)
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
for name, _, detail in failed:
    print(f"  FAILED: {name}  {detail}")
raise SystemExit(1 if failed else 0)
