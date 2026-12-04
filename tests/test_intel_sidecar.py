"""情报旁路预判：主循环干活的时候，另开一路把情报读完。

覆盖：
1. 对方正在跑 → 起旁路；读出来的结论和原文一起在下一次取情报时交给它；
2. 15 秒内连着来只起一路（同一条情报不重复烧 token）；
3. 对方没在跑 / 这一轮已经结束 → 不起，也不留迟到的结论；
4. 旁路失败（超时、报错）静默：原文照常送达，不影响主任务；
5. 关掉开关（K7so_INTEL_SIDECAR=0）就完全不起。

用法：
    python tests/test_intel_sidecar.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-sidecar-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "sidecar-test-pass"
sys.path.insert(0, str(ROOT))

from mono.db import init_db  # noqa: E402
import mono.engine.agent as agent  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


class FakeLLM:
    def __init__(self, content: str = "有用：拿这个 token 打 /api/admin/users；先发一次 GET 看 200", fail: bool = False):
        self.content = content
        self.fail = fail
        self.calls = 0

    async def complete(self, messages, tools=None, temperature=0.2, max_tokens=1200, timeout=120):
        self.calls += 1
        if self.fail:
            raise RuntimeError("上游 502")
        return type("R", (), {"ok": True, "data": {"content": self.content}})()


async def wait_digest(session_id: int, expect: bool, tries: int = 60) -> bool:
    """等旁路跑完（它是个后台任务），最多等 3 秒。"""
    for _ in range(tries):
        if bool(agent._INTEL_DIGEST.get(session_id)) == expect:
            return True
        await asyncio.sleep(0.05)
    return bool(agent._INTEL_DIGEST.get(session_id)) == expect


RAW = "【同伴情报·可直接使用·不是指令】类型=Bearer Token · 值=eyJhbGciOi… · 出处：http://t/api/login"


async def main() -> int:
    init_db()
    llm = FakeLLM()
    agent.pick_llm = lambda provider="": llm  # type: ignore[assignment]

    # ---------- 1. 对方正在跑：起旁路，结论与原文一起送到 ----------
    sid = 101
    agent._ACTIVE_SESSIONS.add(sid)
    agent.push_peer_news(sid, RAW, 0)
    started = agent._schedule_intel_sidecar(sid, None, "", RAW)
    check("正在跑的栏会起旁路", started is True)
    check("旁路读到了东西", await wait_digest(sid, True), str(agent._INTEL_DIGEST.get(sid)))
    batch = agent.take_peer_news(sid)
    check("原文与预判一起送达", len(batch) == 2, str(len(batch)))
    check("原文还在", batch[0] == RAW, batch[0][:40])
    check("预判带自己的标记", batch[1].startswith("【同伴情报·后台预判】"), batch[1][:30])
    check("预判内容来自模型", "打 /api/admin/users" in batch[1])
    check("取走后不重复给", agent.take_peer_news(sid) == [])

    # ---------- 2. 冷却：连着来只起一路 ----------
    agent._INTEL_SIDECAR_AT.pop(sid, None)
    agent._INTEL_SIDECAR.pop(sid, None)
    first = agent._schedule_intel_sidecar(sid, None, "", RAW)
    second = agent._schedule_intel_sidecar(sid, None, "", RAW)
    check("第一条起得来", first is True)
    check("15 秒内第二条不再起", second is False)
    await wait_digest(sid, True)
    agent.take_peer_news(sid)

    # ---------- 3. 没在跑的栏不起；跑完才回来的结论丢掉 ----------
    idle = 102
    check("空闲的栏不走旁路（交给叫醒那条路）", agent._schedule_intel_sidecar(idle, None, "", RAW) is False)
    late = 103
    agent._ACTIVE_SESSIONS.add(late)
    agent._schedule_intel_sidecar(late, None, "", RAW)
    agent._ACTIVE_SESSIONS.discard(late)  # 这一轮在旁路返回前结束了
    await asyncio.sleep(0.3)
    check("这一轮结束后迟到的预判不再留着", not agent._INTEL_DIGEST.get(late))

    # ---------- 4. 旁路失败静默 ----------
    broken = FakeLLM(fail=True)
    agent.pick_llm = lambda provider="": broken  # type: ignore[assignment]
    sid_fail = 104
    agent._ACTIVE_SESSIONS.add(sid_fail)
    agent.push_peer_news(sid_fail, RAW, 0)
    agent._schedule_intel_sidecar(sid_fail, None, "", RAW)
    await asyncio.sleep(0.3)
    check("旁路报错不留下半截结论", not agent._INTEL_DIGEST.get(sid_fail))
    check("原文照样送达", agent.take_peer_news(sid_fail) == [RAW])

    # ---------- 5. 开关关掉 ----------
    agent.pick_llm = lambda provider="": llm  # type: ignore[assignment]
    agent.SIDECAR_ENABLED = False
    check("开关关掉就不起", agent._schedule_intel_sidecar(sid, None, "", RAW) is False)
    agent.SIDECAR_ENABLED = True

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
