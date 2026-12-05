"""被打断的自动继续要能接回来：勾了能力没验完，重启不能当成「测完了」。

用法：
    python tests/test_resume_after_restart.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-resume-")
os.environ["K7so_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso, set_settings  # noqa: E402
from mono.engine import coverage  # noqa: E402
from mono.api import chat as chat_api  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


init_db()

with db() as conn:
    ts = now_iso()
    conn.execute(
        "INSERT INTO chat_sessions (id, title, username, created_at, updated_at) VALUES (1,'会话一','admin',?,?)",
        (ts, ts),
    )
    conn.execute(
        "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (1,'user','把 example.com 测一遍',?)",
        (ts,),
    )

# 勾了三项能力，只验完一项 → 还剩两项
set_settings({"auto_continue": "true", "capabilities": '["unauthorized","sqli","ssrf"]'})
coverage.mark(1, "unauthorized", "clean", "401 挡住了")

cands = chat_api.resume_candidates()
check("重启后能认出没验完的会话", [c["id"] for c in cands] == [1], str(cands))
check("算得清还剩几项", cands and cands[0]["pending"] == 2, str(cands))

chat_api.mark_auto_stop(1, "用户点了停止")
check("用户点过停止的不再自动开工", chat_api.resume_candidates() == [])
chat_api.clear_auto_stop_mark(1)
check("用户发新消息后又能接着跑", [c["id"] for c in chat_api.resume_candidates()] == [1])

set_settings({"auto_continue": "false"})
check("自动继续关着时一律不续跑", chat_api.resume_candidates() == [])
set_settings({"auto_continue": "true"})

coverage.mark(1, "sqli", "clean", "已验")
coverage.mark(1, "ssrf", "blocked", "内网被封")
check("能力全验完后不再续跑", chat_api.resume_candidates() == [])

# 续跑本身：把真的 run 起起来，确认进度条上写了「接着验」，不是静默重开
coverage.mark(1, "ssrf", "pending", "")
with db() as conn:
    conn.execute("UPDATE coverage_marks SET status='inconclusive' WHERE session_id=1 AND cap_key='ssrf'")


async def _fake_resume():
    old_sleep = asyncio.sleep
    async def fast(_seconds):
        return None
    asyncio.sleep = fast
    try:
        return await chat_api.resume_interrupted()
    finally:
        asyncio.sleep = old_sleep
        for run in list(chat_api._RUNS.values()):
            if run.task and not run.task.done():
                run.task.cancel()


resumed = asyncio.run(_fake_resume())
check("续跑真的把那一条接回来了", resumed == [1], str(resumed))
with db() as conn:
    note = conn.execute(
        "SELECT content FROM chat_messages WHERE session_id=1 AND content LIKE '%接着把没验完的能力补齐%'"
    ).fetchone()
check("进度里说明了是重启续跑", bool(note), str(note))

failed = [r for r in RESULTS if not r[1]]
print("\n" + "=" * 60)
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
for name, _, detail in failed:
    print(f"  FAILED: {name}  {detail}")
raise SystemExit(1 if failed else 0)
