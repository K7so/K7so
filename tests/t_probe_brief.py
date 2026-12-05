"""复现「承上摘要落库可见」失败：打印事件与库里的 progress 行。"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-probe-")
os.environ["MONO_DATA_DIR"] = TMP
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso  # noqa: E402
import mono.engine.agent as agent  # noqa: E402
from mono.engine.capabilities import save_enabled  # noqa: E402


class FakeLLM:
    name = "Fake"
    model = "fake-1"
    key = "fake"

    def __init__(self, texts):
        self.texts = texts
        self.index = 0
        self.seen = []

    def _next(self):
        if self.index >= len(self.texts):
            return self.texts[-1]
        t = self.texts[self.index]
        self.index += 1
        return t

    async def stream_complete(self, messages, tools=None, **kw):
        self.seen.append([dict(m) for m in messages])
        text = self._next()
        for s in range(0, len(text), 12):
            yield ("text", text[s : s + 12])
        yield ("final", {"message": {"role": "assistant", "content": text}, "finish_reason": "stop"})


LONG = "已确认管理后台的登录接口在未携带 Cookie 时直接返回 200。"


def main():
    init_db()
    save_enabled(["unauthorized", "sqli_char"])
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            ("probe", "admin", now_iso(), now_iso()),
        )
        sid = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (sid, "user", "把目标过一遍", "", now_iso()),
        )
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (sid, "progress", "已确认 /login 存在，接下来看接口", "step", now_iso()),
        )
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (sid, "assistant", LONG, "", now_iso()),
        )

    llm = FakeLLM(["这一轮去测 /api/admin/users 的鉴权。\n\n结果：未授权可读。"] * 8)
    agent.pick_llm = lambda provider="": llm
    events = []

    async def go():
        async for e in agent.run_agent(sid, "admin"):
            events.append(e)

    asyncio.run(go())
    print("brief_line_now=", repr(agent._round_brief_line(sid)))
    print("events_progress:")
    for e in events:
        if e.get("type") == "progress":
            print("  ", repr(str(e.get("content"))[:60]))
    with db() as conn:
        rows = [str(r["content"]) for r in conn.execute(
            "SELECT content FROM chat_messages WHERE session_id=? AND role='progress'", (sid,)
        ).fetchall()]
    print("db_progress:")
    for r in rows:
        print("  ", repr(r[:60]))
    print("has_carry=", any(r.startswith("承上：") for r in rows))


if __name__ == "__main__":
    main()
