"""同一句进展为什么会出现四次：跨轮去重、重复轮次刹车、回放与前端兜底。

用脚本化假模型复现用户截图里的场景：同一个打不通的请求，自动继续一轮轮跑，
模型每轮都把「关键发现：/query 返回 50000 JSON 解析错误」原样说一遍。

覆盖：
1. 跨轮去重：同一个任务里同一句进展只播一次（历史记录里也只有一条）；
2. 原地打转刹车：连续两轮一句新的都没有就停下，并说清为什么停；
3. 回放兜底：旧数据里连着存了好几遍的同句，回放时合成一条；
4. 前端兜底：紧挨着重复的进度不再插一条。

用法：
    python tests/test_progress_dup.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-dup-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "dup-test-pass"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso, set_settings  # noqa: E402
import mono.engine.agent as agent  # noqa: E402
from mono.api import chat as chat_api  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []

LINE = "关键发现：/query 返回 50000 JSON 解析错误，说明存在真实路由"


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def reply(text: str) -> dict:
    return {"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}


def tool_call(name: str = "platform_overview", call_id: str = "call_1", content: str = "") -> dict:
    """一步里既调工具、又说了那句「关键发现」——真实场景里重复的就是这条进度。"""
    return {
        "message": {
            "role": "assistant",
            "content": content,
            "tool_calls": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps({})},
                }
            ],
        },
        "finish_reason": "tool_calls",
    }


class FakeLLM:
    """每一轮都吐同一句「关键发现」，中间夹一次工具调用，模拟反复打同一个失败请求。"""

    name = "Fake"
    model = "fake-1"
    key = "fake"

    def __init__(self, limit: int = 999):
        self.calls = 0
        self.limit = limit

    def _next(self) -> dict:
        self.calls += 1
        # 一直在打同一个接口、每次都失败，一边打一边重复同一句「关键发现」
        if self.calls > self.limit:
            return reply("先停在这里。")
        return tool_call("platform_overview", f"call_{self.calls}", LINE)

    async def stream_complete(self, messages, tools=None, **kwargs):
        item = self._next()
        yield ("final", item)

    async def complete(self, messages, tools=None, **kwargs):
        from mono.connectors.base import ConnectorResult

        item = self._next()
        return ConnectorResult(True, "ok", {"message": item["message"], "finish_reason": item["finish_reason"]})


def use(llm: FakeLLM) -> None:
    agent.pick_llm = lambda provider="": llm  # type: ignore[assignment]


def new_session(title: str = "dup") -> int:
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            (title, "admin", now_iso(), now_iso()),
        )
        return int(cur.lastrowid)


def say(session_id: int, text: str, role: str = "user") -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
            (session_id, role, text, now_iso()),
        )


def progress_rows(session_id: int, text: str = LINE) -> int:
    with db() as conn:
        return int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM chat_messages WHERE session_id=? AND role='progress' AND content=?",
                (session_id, text),
            ).fetchone()["c"]
        )


async def drain(gen) -> list[dict]:
    events = []
    async for event in gen:
        events.append(event)
    return events


async def test_cross_round_dedupe() -> None:
    sid = new_session("跨轮去重")
    llm = FakeLLM()
    use(llm)
    shared: set[str] = set()
    stats: dict = {}
    await drain(agent.run_agent(sid, "admin", stats=stats, seen_lines=shared))
    first = progress_rows(sid)
    check("第一轮把这句话播出来", first == 1, f"{first} 条")
    check("第一轮算新话", int(stats.get("new_lines") or 0) >= 1, str(stats))

    use(FakeLLM())
    stats2: dict = {}
    await drain(agent.run_agent(sid, "admin", stats=stats2, seen_lines=shared))
    check("第二轮同一句不再落第二条", progress_rows(sid) == 1, f"{progress_rows(sid)} 条")
    check("第二轮记成重复", int(stats2.get("repeat_lines") or 0) >= 1, str(stats2))
    check("第二轮没有新话", int(stats2.get("new_lines") or 0) == 0, str(stats2))

    # 不传共享集合也不再重播：进程里按会话记着最近三分钟说过的话，
    # 换一轮、换一次手动发送都算「刚说过」
    sid2 = new_session("不共享")
    use(FakeLLM())
    await drain(agent.run_agent(sid2, "admin"))
    use(FakeLLM())
    await drain(agent.run_agent(sid2, "admin"))
    check("跨轮同句也不再重播", progress_rows(sid2) == 1, f"{progress_rows(sid2)} 条")

    # 但窗口只压三分钟：过期的旧账清掉之后，同样的说法该重新上屏
    agent._PROGRESS_RECENT[int(sid2)] = __import__("collections").deque([("已盘点平台现状", -9999.0)])
    agent._PROGRESS_STAMP[int(sid2)] = -9999.0
    use(FakeLLM())
    await drain(agent.run_agent(sid2, "admin"))
    check("过了窗口期照常播报", progress_rows(sid2) == 2, f"{progress_rows(sid2)} 条")


async def test_auto_loop_stops_on_repeat() -> None:
    set_settings({"auto_continue": "true"})
    sid = new_session("原地打转")
    say(sid, "帮我把 /query 这个接口往下打")
    use(FakeLLM())
    events = await drain(chat_api._auto_loop(sid, "admin", ""))
    ends = [e for e in events if e.get("type") == "auto_end"]
    check("自动继续自己停了", bool(ends), str([e.get("type") for e in events])[:200])
    reason = str(ends[-1].get("reason") or "") if ends else ""
    check("停的理由说清了是重复", "重复" in reason or "新结论" in reason, reason[:120])
    check("没有跑到四轮才停", int(ends[-1].get("rounds") or 0) <= 3, str(ends[-1] if ends else {}))
    rows = progress_rows(sid)
    check("这段里同一句只出现一次", rows == 1, f"{rows} 条")


def test_collapse_progress() -> None:
    messages = [
        {"role": "progress", "content": LINE, "level": "highlight"},
        {"role": "progress", "content": LINE, "level": "highlight"},
        {"role": "progress", "content": LINE, "level": "highlight"},
        {"role": "progress", "content": LINE, "level": "highlight"},
        {"role": "progress", "content": "已经拿到响应，接下来看 header 要求", "level": "step"},
    ]
    out = chat_api._collapse_progress([dict(item) for item in messages])
    check("回放把连着四遍的同句合成一条", len(out) == 2, f"{len(out)} 条")
    check("合成后留下的是第一句", out[0]["content"] == LINE)
    check("不同的话不受影响", out[1]["content"].startswith("已经拿到响应"))

    keep = [
        {"role": "progress", "content": LINE, "level": "highlight"},
        {"role": "progress", "content": "中间夹了别的一句话", "level": "step"},
        {"role": "progress", "content": LINE, "level": "highlight"},
    ]
    out2 = chat_api._collapse_progress([dict(item) for item in keep])
    check("中间隔了一句也认得出是同一句", len(out2) == 2, f"{len(out2)} 条")

    # 回放只压「三分钟内刚说过」的：隔了半小时又说同样的话，实时本来就播，
    # 回放不能按整个会话把它吃掉，否则刷新之后过程比实时少几行
    later = [
        {"role": "progress", "content": LINE, "level": "step", "created_at": "2026-12-04 10:00:00"},
        {"role": "assistant", "content": "先小结一下", "created_at": "2026-12-04 10:01:00"},
        {"role": "progress", "content": LINE, "level": "step", "created_at": "2026-12-04 10:40:00"},
    ]
    out3 = chat_api._collapse_progress([dict(item) for item in later])
    check("隔了半小时的同一句照常保留", sum(1 for item in out3 if item["role"] == "progress") == 2, str(len(out3)))

    quick = [
        {"role": "progress", "content": LINE, "level": "step", "created_at": "2026-12-04 10:00:00"},
        {"role": "assistant", "content": "继续", "created_at": "2026-12-04 10:00:30"},
        {"role": "progress", "content": LINE, "level": "step", "created_at": "2026-12-04 10:00:40"},
    ]
    out4 = chat_api._collapse_progress([dict(item) for item in quick])
    check("一分钟内的重复照旧压掉", sum(1 for item in out4 if item["role"] == "progress") == 1, str(len(out4)))


def test_frontend_guard() -> None:
    js = (ROOT / "mono/static/app.js").read_text(encoding="utf-8")
    duo = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
    check("单会话页有相邻去重", 'const same = last && last.role === "progress"' in js)
    check("双栏页有相邻去重", 'const same = last && last.role === "progress"' in duo)
    # 「A、B、A、B」交替重复：只比上一条永远抓不住，两边都改成最近 8 条里找
    check("单会话页按窗口去重", "function recentProgressDup(" in js and "recentProgressDup(messages, text)" in js)
    check("双栏页按窗口去重", "recentProgressDup(messages, text)" in duo)
    # 长会话不把上千条一次性铺进 DOM
    check("单会话页有渲染窗口", "CHAT_RENDER_MIN" in js and "chat-earlier" in js)
    check("双栏页也有渲染窗口", "data-duo-earlier" in duo and "lane.window" in duo)
    check("气泡 HTML 有缓存", "BUBBLE_CACHE" in js and "bubbleBody(message, text)" in js)


async def main() -> int:
    init_db()
    await test_cross_round_dedupe()
    await test_auto_loop_stops_on_repeat()
    test_collapse_progress()
    test_frontend_guard()
    failed = [item for item in RESULTS if not item[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    for name, _, detail in failed:
        print(f"  FAIL {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
