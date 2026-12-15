"""SSE 事件投递回归测试：订阅期间后台 publish 的事件不能丢。

用法：
    python tests/test_sse_stream.py

背景：`run_events` 先对 `run.events` 做快照回放历史，回放完如果直接看
`run.done` 就发 stream_end，会把「快照之后、收尾之前」才 publish 进队列的
那一批事件整轮丢掉——自动继续在界面上就表现为「只回一句就没了」。
这里用可控的协程交错把这条竞态确定性地复现出来，锁住修复。
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-sse-")
os.environ["K7so_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from mono.api import chat as chat_mod  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


async def _scenario() -> list[dict]:
    """确定性地复现「订阅前 3 条 + 订阅后 5 条 + 立即收尾」的竞态。"""
    run = chat_mod._Run(1)

    # 订阅之前就 publish 的三条：只进 run.events，不进任何队列
    for i in range(3):
        chat_mod._publish(run, {"type": "p", "n": i})

    got: list[dict] = []

    async def subscriber() -> None:
        async for event in chat_mod.run_events(run, after=0):
            got.append(event)

    task = asyncio.create_task(subscriber())
    # 让订阅者跑起来：完成订阅、对 run.events 拍下 [0,1,2] 的快照
    await asyncio.sleep(0)

    # 此刻订阅已建立，再 publish 一批（会同时进 run.events 和订阅者队列），
    # 随后立刻收尾——正是修复前会丢事件的那段窗口
    for i in range(3, 8):
        chat_mod._publish(run, {"type": "p", "n": i})
    chat_mod._finish_run(run)

    await task
    return got


def main() -> int:
    got = asyncio.run(_scenario())

    payload = [e for e in got if e.get("type") == "p"]
    seqs = [int(e.get("seq") or 0) for e in payload]
    ns = [e.get("n") for e in payload]

    check("八条事件一条不少", len(payload) == 8, f"收到 {len(payload)} 条：{ns}")
    check("顺序不被打乱", seqs == list(range(1, 9)), str(seqs))
    check("内容与顺序一致", ns == list(range(8)), str(ns))
    check("末尾有 stream_end", got[-1].get("type") == "stream_end", str(got[-1])[:120])

    # 重连（after=5）只补 6 之后的，已看过的 1-5 不再重发
    run2 = chat_mod._Run(2)
    for i in range(6):
        chat_mod._publish(run2, {"type": "p", "n": i})
    chat_mod._finish_run(run2)
    replayed: list[dict] = []

    async def replay() -> None:
        async for event in chat_mod.run_events(run2, after=3):
            replayed.append(event)

    asyncio.run(replay())
    replay_seq = [int(e.get("seq") or 0) for e in replayed if e.get("type") == "p"]
    check("重连只补 after 之后的事件", replay_seq == [4, 5, 6], str(replay_seq))
    check("重连末尾也有 stream_end", replayed[-1].get("type") == "stream_end", str(replayed[-1])[:120])

    failed = [r for r in RESULTS if not r[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    for name, _, detail in failed:
        print(f"  FAILED: {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
