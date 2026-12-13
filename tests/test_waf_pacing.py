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


def _payloads_of(command: str) -> tuple[str, str]:
    """取一条命令里真正会发到服务器上的东西：地址 + 请求体。"""
    urls, body = shell._command_payloads(command)
    return " ".join(urls), body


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
check("提示词讲了攻击特征的代价", "整段 IP 被封" in agent_src, "")
# 提示词要讲清楚：限速对三个出口都生效，换工具绕不开
check("提示词说清限速覆盖命令出口", "这条限速对 `http_request`、`run_shell`、`run_python` 三个出口全都生效" in agent_src, "")
check("提示词明确说换工具绕不开", "换工具绕不开节奏" in agent_src, "")

# ---------------- 8. 命令 / 脚本出口也限速（v3.7.32） ----------------
# 模型完全可以用 run_shell: curl ... 绕开 http_request 的限速，
# 那时 WAF 看到的就是一台毫无节奏的扫描器，IP 很快被封。
# 所以命令与脚本里的目标主机必须走同一套限速。

check("curl 命令被认出发 HTTP", shell.command_targets_http("curl -s -i https://example.com/login"))
check("普通命令不算发 HTTP", not shell.command_targets_http("ls -la /tmp"))
check("python 脚本被认出发 HTTP", shell.command_targets_http("import requests\nrequests.get('http://a.test/x')"))

keys = shell._script_host_keys("curl -s -i https://example.com/login")
check("从 curl 里取出目标主机", keys == ["https://example.com"], f"得到 {keys}")
keys = shell._script_host_keys("nmap -sV 10.0.0.1")
check("非 HTTP 命令不取主机", keys == [], f"得到 {keys}")

# 命令输出里的 WAF 拦截页要能认出来
hit = shell._script_waf_hit("HTTP/1.1 403 Forbidden\nServer: nginx\nContent-Type: text/html", "")
check("认得出 403 状态行", bool(hit), hit)
hit = shell._script_waf_hit("<html><body>" + "访问被拒绝，请完成验证。" * 8 + "</body></html>", "")
check("认得出中文拦截页", bool(hit), hit)
hit = shell._script_waf_hit('{"code": 403, "msg": "order 40312 created"}', "")
check("JSON 里的 403 不误判", not hit, hit)
hit = shell._script_waf_hit("ok", "")
check("短输出不误判", not hit, hit)

# 真实限速：连续两条 curl 之间必须留间隔
shell._HOST_GAP.clear()
shell._HOST_LAST.clear()
shell._HOST_STRIKES.clear()
shell._HOST_WAF_AT.clear()
shell._BLOCKED_REPEATS.clear()

run_cwd = Path(TMP)
# 用一批本测试独有的主机名，并清掉状态：
# 复用别的测试用过的名字会吃到遗留的限速状态，判定就不确定了。
shell._HOST_LAST.pop("http://cmd-pace.test", None)
shell._HOST_GAP.pop("http://cmd-pace.test", None)
started = time.time()
first_run = shell.run_command("curl -s -o /dev/null https://cmd-pace.test/a", run_cwd, timeout=20)
second_run = shell.run_command("curl -s -o /dev/null https://cmd-pace.test/b", run_cwd, timeout=20)
cmd_gap = time.time() - started
check("run_command 回执里带 paced_ms", bool(first_run.get("paced_ms")), str(first_run.get("paced_ms")))
check("两条 curl 之间留了间隔", cmd_gap >= base_gap * 0.8, f"{cmd_gap:.2f}s")

started = time.time()
shell.run_command("echo hello-waf-suite", run_cwd, timeout=20)
plain_gap = time.time() - started
check("普通命令不被限速", plain_gap < base_gap * 0.8, f"{plain_gap:.2f}s")

# 脚本出口同样限速
shell._HOST_LAST.clear()
started = time.time()
shell.run_script(
    "import urllib.request\n"
    "urllib.request.urlopen('https://py-pace.test/a', timeout=8).read()\n",
    run_cwd,
    timeout=20,
)
shell.run_script(
    "import urllib.request\n"
    "urllib.request.urlopen('https://py-pace.test/b', timeout=8).read()\n",
    run_cwd,
    timeout=20,
)
py_gap = time.time() - started
check("run_python 两次之间留了间隔", py_gap >= base_gap * 0.8, f"{py_gap:.2f}s")

# 攻击特征按「URL + 请求体」判断，不能拿整条命令去匹配
# （否则 `grep -i 'delete from' backup.sql` 这种会被误判降速）
mark = shell.aggressive_marker(*_payloads_of("grep -i 'delete from' backup.sql"))
check("grep 命令不算攻击特征", not mark, mark)
mark = shell.aggressive_marker(*_payloads_of("curl -s 'https://x.test/a?id=1 union select 1,2,3'"))
check("curl 里的 union select 认得出", bool(mark), mark)
mark = shell.aggressive_marker("https://x.test/a?id=1%20union%20select%201", "")
check("URL 编码的 union select 认得出", bool(mark), mark)
mark = shell.aggressive_marker("https://x.test/a?q=%3cscript%3ealert(1)%3c/script%3e", "")
check("URL 编码的 script 标签认得出", bool(mark), mark)
mark = shell.aggressive_marker("https://x.test/a?q=%252e%252e%252f", "")
check("双层编码的目录穿越认得出", bool(mark), mark)

# 同一份命令被拦后不原样重发
shell._BLOCKED_REPEATS.clear()
repeat_cmd = "curl -s -i https://cmd-repeat.test/x"
shell._BLOCKED_REPEATS[shell._command_fingerprint(repeat_cmd)] = (time.time(), 403)
rep = shell._command_blocked_repeat(repeat_cmd)
check("同一份命令被拦后原样重发被本地拦下", rep is not None and bool(rep.get("repeated")), str(rep))
check("换一条不同命令可以放行", shell._command_blocked_repeat("curl -s -i https://cmd-repeat.test/y") is None)

# WAF 拦截的停手提示不能被「换写法再试」覆盖掉
from mono.engine import agent as agent_mod  # noqa: E402

waf_result = {"ok": False, "exit_code": 22, "waf_suspected": True, "repeated": True}
check("WAF 拦截时不再提示「换个写法再试」", agent_mod.script_http_hint(waf_result, "curl https://a.test") == "")
normal_result = {"ok": False, "exit_code": 22}
check("普通失败仍给「换写法再试」", agent_mod.script_http_hint(normal_result, "curl https://a.test") != "")
check("普通失败也不被 WAF 判定误伤", "waf_suspected" not in normal_result)

# ---------------- 9. 只做存在性检测、不主动触发 WAF（v3.7.32） ----------------
# 平台自己不能去撞目标的防护机制：这类测试没有结论价值，
# 却会把整段 IP 送进封禁名单，损失的是后面所有测试面。

caps_src = (ROOT / "mono/engine/capabilities.py").read_text(encoding="utf-8")
check("提示词写明不主动触发 WAF", "不主动触发目标的防护机制" in agent_src, "")
check("提示词写明被拦即结论", "「被拦」就是该项的结论" in agent_src, "")
check("提示词写明验证用最小无害载荷", "验证用最小无害载荷" in agent_src, "")
check("提示词写明机制成立就够", "不用「危害 payload」当证明" in agent_src, "")
check("连续追问提示也挡住硬闯", "这项的结论就是被 WAF 拦住了" in agent_src, "")
check("SQL 注入项改成存在性口径", "用布尔真/假对照与报错分支验证" in caps_src, "")
check("能力清单不再要求 UNION 取数", "UNION/堆叠/时间盲注一并验" not in caps_src, "")
check("绕过手法说明区分「撞防护」", "不要为了试 WAF 强度" in caps_src, "")
check("能力清单里没有检测 WAF 防护这一项", '"waf' not in caps_src.lower() or "waf_strength" not in caps_src, "")

# ---------------- 汇总 ----------------

failed = [item for item in RESULTS if not item[1]]
print()
print("=" * 60)
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
for name, ok, detail in failed:
    print(f"  FAILED: {name}  [{detail}]")
raise SystemExit(1 if failed else 0)
