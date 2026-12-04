"""同一个模型怎么「一次想三件事」：一步发多个动作并发跑，退化时平台中途催。

单次生成是串行的，能并行的是「同一批动作」和「同一批里的多个工具调用」。
这里锁三件事：
1. 系统提示里明确要求一步给 2-3 个互不依赖的调用（并说清为什么快）；
2. 连续两步只发一个动作，平台会插一条并发提醒（最多两次，不啰嗦）；
3. 一步真的发了两个动作时，界面上看得到「并行发出 2 个动作」，两个结果都回给模型。

用法：
    python tests/test_parallel_speed.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-parallel-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "parallel-test-pass"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso  # noqa: E402
import mono.engine.agent as agent  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def call(name: str, call_id: str, args: dict | None = None) -> dict:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(args or {})},
    }


def tools_reply(calls: list[dict], content: str) -> dict:
    return {
        "message": {"role": "assistant", "content": content, "tool_calls": calls},
        "finish_reason": "tool_calls",
    }


def reply(text: str) -> dict:
    return {"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}


class RecordingLLM:
    """按脚本回话，同时把每次看到的 system 提示记下来，用来查「平台有没有催」。"""

    name = "Fake"
    model = "fake-1"
    key = "fake"

    def __init__(self, script):
        self.script = script
        self.calls = 0
        self.system_seen: list[list[str]] = []
        self.full_seen: list[list[dict]] = []

    def _next(self) -> dict:
        self.calls += 1
        if self.calls <= len(self.script):
            return self.script[self.calls - 1]
        return reply("这一轮先到这。")

    async def stream_complete(self, messages, tools=None, **kwargs):
        self.system_seen.append([str(m.get("content") or "") for m in messages if m.get("role") == "system"])
        self.full_seen.append([dict(m) for m in messages])
        yield ("final", self._next())

    async def complete(self, messages, tools=None, **kwargs):
        from mono.connectors.base import ConnectorResult

        item = self._next()
        return ConnectorResult(True, "ok", {"message": item["message"], "finish_reason": item["finish_reason"]})


def new_session(title: str) -> int:
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            (title, "admin", now_iso(), now_iso()),
        )
        sid = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
            (sid, "user", "帮我把 example.com 测一遍，按能力清单推进", now_iso()),
        )
        return sid


async def drain(gen) -> list[dict]:
    events = []
    async for event in gen:
        events.append(event)
    return events


async def main() -> int:
    init_db()

    # ---------- 1. 提示词里把「一步三件事」写成硬规矩 ----------
    prompt = agent.SYSTEM_PROMPT
    check("提示词要求一次给 2-3 个调用", "一次给出 2-3 个工具调用" in prompt)
    check("提示词说清了为什么快", "2-3 倍" in prompt and "串行" in prompt)
    check("提示词给了必须分步的例外", "必须先拿到上一步的结果" in prompt)

    # ---------- 2. 连续两步只发一个动作：平台中途催 ----------
    sid = new_session("串行会被催")
    llm = RecordingLLM(
        [
            tools_reply([call("platform_overview", "c1")], "已盘点平台现状，接下来看资产"),
            tools_reply([call("list_assets", "c2")], "已核对资产台账，接下来看风险"),
            tools_reply([call("list_findings", "c3")], "已梳理风险清单，接下来看连接器"),
            reply("先到这。"),
        ]
    )
    agent.pick_llm = lambda provider="": llm  # type: ignore[assignment]
    await drain(agent.run_agent(sid, "admin"))
    nudged = [i for i, seen in enumerate(llm.system_seen) if any("【平台提示·并发】" in s for s in seen)]
    check("连续两步单发之后会催", bool(nudged), f"共 {len(llm.system_seen)} 次模型调用")
    check("催在第三步之前就到位", bool(nudged) and nudged[0] <= 2, str(nudged))
    # 提醒是追加进上下文的，后面的调用都会带着它——查条数，不查「出现过几次调用」
    last = llm.system_seen[-1] if llm.system_seen else []
    check("同一轮最多催两次", sum(s.count("【平台提示·并发】") for s in last) <= 2, str(len(last)))

    # ---------- 3. 一步两个动作：界面看得到并发，两个结果都回来 ----------
    sid2 = new_session("一步两个动作")
    llm2 = RecordingLLM(
        [
            tools_reply(
                [call("platform_overview", "b1"), call("list_assets", "b2")],
                "同时盘点平台与资产，接下来看风险",
            ),
            reply("这一批结果都拿到了，先到这。"),
        ]
    )
    agent.pick_llm = lambda provider="": llm2  # type: ignore[assignment]
    events = await drain(agent.run_agent(sid2, "admin"))
    said = [str(e.get("content") or "") for e in events if e.get("type") == "progress"]
    check("界面能看到并行发出", any("并行发出 2 个动作" in s for s in said), str(said[:5]))
    # 下一步的上下文里应该同时出现两条工具结果（说明两个动作都执行、结果都回给了模型）
    second = llm2.full_seen[1] if len(llm2.full_seen) > 1 else []
    tool_rows = [m for m in second if m.get("role") == "tool"]
    check("两个动作都真的执行了", len(tool_rows) >= 2, f"{len(tool_rows)} 条工具结果")
    check(
        "两条结果对得上各自的调用",
        {"b1", "b2"} <= {str(m.get("tool_call_id") or "") for m in tool_rows},
        str([m.get("tool_call_id") for m in tool_rows]),
    )

    failed = [name for name, ok, _ in RESULTS if not ok]
    print("\n" + "=" * 56)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    if failed:
        print("失败项：" + "、".join(failed))
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
