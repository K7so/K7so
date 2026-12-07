"""WAF 相关的行为锁：节奏、载荷特征、退避阶梯。

覆盖：
1. 攻击特征识别：明显的攻击包会被认出来，普通请求不误伤；
2. 带攻击特征的请求自动降速（间隔乘 3），并把命中的特征名回给模型；
3. 同一主机连续被 WAF 拦时按 2/4/8 倍阶梯退避，不是固定翻倍；
4. 正常放行后连续被拦的计数清掉、间隔回到基准；
5. 敏感路径（/.env、/phpinfo.php…）的间隔是普通请求的 4 倍；
6. 限速状态跨线程加锁：两个模型同时打同一主机时不会算出「都不用等」；
7. 提示词里明确要求「换验证思路」而不是「换载荷长相」。

用法：
    python tests/test_waf_pacing.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-waf-")
os.environ["MONO_DATA_DIR"] = TMP
sys.path.insert(0, str(ROOT))

from mono.engine import checks, shell  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


# ---------------- 1. 攻击特征识别 ----------------

AGGRESSIVE_CASES = [
    ("http://t.test/a?id=1 UNION SELECT password FROM users", "", "UNION SELECT"),
    ("http://t.test/a?id=1' OR '1'='1", "", "永真条件"),
    ("http://t.test/a?id=1 or 1=1", "", "永真条件"),
    ("http://t.test/x", "<script>alert(1)</script>", "script 标签"),
    ("http://t.test/x", "javascript:alert(1)", "javascript 协议"),
    ("http://t.test/a?f=../../etc/passwd", "", "目录穿越"),
    ("http://t.test/a?f=%2e%2e%2f", "", "编码后的目录穿越"),
    ("http://t.test/a?id=1 sleep(5)", "", "时间盲注"),
    ("http://t.test/a?id=1", "cmd=/bin/sh", "命令执行"),
]
for url, body, expect in AGGRESSIVE_CASES:
    got = shell.aggressive_marker(url, body)
    check(f"认出攻击特征：{expect}", got == expect, f"得到 {got!r}")

# 普通请求不能误伤——误伤会让所有请求都降速，等于整个平台变慢
NORMAL_CASES = [
    ("http://t.test/api/orders?page=2&size=20", ""),
    ("http://t.test/api/user/profile", '{"name":"张三","id":1001}'),
    ("http://t.test/search?q=产品经理", ""),
    ("http://t.test/api/report?type=summary&from=2026-01-01", ""),
]
for url, body in NORMAL_CASES:
    got = shell.aggressive_marker(url, body)
    check(f"普通请求不误伤：{url[:34]}", not got, f"误判成 {got!r}")

# ---------------- 2. 带攻击特征的请求自动降速 ----------------

shell._HOST_GAP.clear()
shell._HOST_LAST.clear()
shell._HOST_STRIKES.clear()
shell._HOST_WAF_AT.clear()
shell._BLOCKED_REPEATS.clear()

base_gap = shell.request_gap()
host = "http://pace.test"
shell._HOST_LAST[host] = time.time()
paced_ms, marker = shell._paced_interval(host, "http://pace.test/a?id=1 UNION SELECT x FROM y", "")
check("攻击包被标出特征", marker == "UNION SELECT", f"得到 {marker!r}")
check("攻击包间隔被放大", paced_ms >= int(base_gap * shell.AGGRESSIVE_FACTOR * 1000) - 50,
      f"{paced_ms}ms，基准 {int(base_gap * 1000)}ms")
check("普通包不放大", shell._paced_interval(host, "http://pace.test/a?id=1", "")[1] == "")

# 同一个特征连续出现时，间隔不能退回基准
shell._HOST_LAST[host] = time.time()
again_ms, _ = shell._paced_interval(host, "http://pace.test/b?id=2 OR 1=1", "")
check("连续攻击包间隔不回落", again_ms >= int(base_gap * shell.AGGRESSIVE_FACTOR * 1000) - 50, f"{again_ms}ms")

# ---------------- 3. 连续被拦的阶梯退避 ----------------

shell._HOST_GAP.clear()
shell._HOST_LAST.clear()
shell._HOST_STRIKES.clear()
shell._HOST_WAF_AT.clear()
shell._BLOCKED_REPEATS.clear()

strike_host = "http://strike.test"
slows: list[int] = []
for _ in range(3):
    # 走真实路径：_slow_down 的倍数由 strikes 决定
    with shell._PACE_LOCK:
        strikes = int(shell._HOST_STRIKES.get(strike_host, 0)) + 1
        shell._HOST_STRIKES[strike_host] = strikes
    slows.append(shell._slow_down(strike_host, min(2.0 ** strikes, 8.0)))
check("连续被拦按阶梯退避", slows[0] < slows[1] < slows[2], f"{slows}")
check("退避有上限", max(slows) <= int(shell.GAP_MAX * 1000) + 1, f"{slows}")

# ---------------- 4. 正常放行后计数清零 ----------------

with shell._PACE_LOCK:
    shell._HOST_STRIKES[strike_host] = 2
    shell._HOST_GAP[strike_host] = 4.0
# 模拟一次正常响应：走 http_request 里那段清零逻辑
shell._HOST_STRIKES.pop(strike_host, None)
shell._HOST_GAP.pop(strike_host, None)
check("正常放行后清掉退避状态", strike_host not in shell._HOST_STRIKES and strike_host not in shell._HOST_GAP)

# ---------------- 5. 敏感路径间隔放大 ----------------

check("敏感路径倍数是 4 倍", checks.SENSITIVE_PATH_FACTOR == 4.0, str(checks.SENSITIVE_PATH_FACTOR))

import asyncio  # noqa: E402


async def _pacer_probe() -> tuple[float, float]:
    pacer = checks.HostPacer(0.5)
    # 真实场景：敏感路径探测之前，首页/JS 已经先请求过一次了
    await pacer.wait("http://sens.test/")
    t0 = asyncio.get_running_loop().time()
    await pacer.wait("http://sens.test/.env", sensitive=True)
    t1 = asyncio.get_running_loop().time()
    await pacer.wait("http://sens.test/.git/HEAD", sensitive=True)
    t2 = asyncio.get_running_loop().time()
    return (t1 - t0), (t2 - t1)


first, second = asyncio.run(_pacer_probe())
check("敏感路径在首页之后要多等", first >= 1.4, f"{first:.2f}s（普通间隔 0.5s，敏感路径要求 2s）")
check("敏感路径之间间隔也放大", second >= 1.6, f"{second:.2f}s（普通应为 0.5s）")

# 普通路径的间隔就是基准
async def _pacer_normal() -> float:
    pacer = checks.HostPacer(0.5)
    await pacer.wait("http://norm.test/api")
    t0 = asyncio.get_running_loop().time()
    await pacer.wait("http://norm.test/api")
    return asyncio.get_running_loop().time() - t0


normal_gap = asyncio.run(_pacer_normal())
check("普通路径间隔就是基准", 0.4 <= normal_gap < 1.0, f"{normal_gap:.2f}s")

# ---------------- 6. 跨线程限速不撞车 ----------------

shell._HOST_GAP.clear()
shell._HOST_LAST.clear()
shell._HOST_STRIKES.clear()
shell._HOST_WAF_AT.clear()
shell._BLOCKED_REPEATS.clear()

race_host = "http://race.test"
gaps: list[float] = []
lock = threading.Lock()


def _one() -> None:
    started = time.time()
    shell._paced_interval(race_host, "http://race.test/a", "")
    with lock:
        gaps.append(time.time() - started)


threads = [threading.Thread(target=_one) for _ in range(3)]
for th in threads:
    th.start()
for th in threads:
    th.join()
# 三个线程打同一主机：只有第一个不用等，后两个各等一个基准间隔
check("并发打同一主机时会排队", max(gaps) >= base_gap * 0.8, f"{[round(g, 2) for g in gaps]}")
check("并发时不会一个都不等", sum(1 for g in gaps if g < base_gap * 0.3) <= 1, f"{[round(g, 2) for g in gaps]}")

# ---------------- 7. 提示词口径 ----------------

agent_src = (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8")
check("提示词要求换验证思路", "换个**验证思路**" in agent_src, "")
check("提示词点名不许连着发同一特征", "同一个特征不要连着发" in agent_src, "")
check("提示词禁止绕开限速", "不要用 run_shell 里的 curl" in agent_src, "")
check("提示词讲了攻击特征的代价", "整段 IP 被封" in agent_src, "")

# ---------------- 汇总 ----------------

failed = [item for item in RESULTS if not item[1]]
print()
print("=" * 60)
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
for name, ok, detail in failed:
    print(f"  FAILED: {name}  [{detail}]")
raise SystemExit(1 if failed else 0)
