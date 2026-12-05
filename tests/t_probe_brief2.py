"""最小复现：承上摘要与历史是否正常。"""
import asyncio, os, sys, tempfile
TMP = tempfile.mkdtemp(prefix="mono-dbg-")
os.environ["MONO_DATA_DIR"] = TMP
sys.path.insert(0, ".")

from mono.db import db, init_db, now_iso
import mono.engine.agent as agent
from mono.engine import coverage
from mono.engine.capabilities import save_enabled

init_db()


def new_session(title):
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            (title, "admin", now_iso(), now_iso()),
        )
        return int(cur.lastrowid)


def say(sid, text, role="user", level=""):
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (sid, role, text, level, now_iso()),
        )


save_enabled(["unauthorized", "sqli_char"])
print("coverage.selected_keys:", coverage.selected_keys())

sid = new_session("t")
say(sid, "把目标过一遍")
say(sid, "已确认 /login 存在，接下来看接口", role="progress", level="step")
say(sid, "LONG text here for assistant", role="assistant")

brief = agent._round_brief(sid)
print("brief len:", len(brief))
print("brief[:150]:", brief[:150])

line = agent._round_brief_line(sid)
print("brief_line:", repr(line))

h = agent._history(sid)
print("history len:", len(h))
print("history roles:", [m.get("role") for m in h])
