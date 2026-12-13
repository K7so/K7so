"""v3.7.32 端到端实测：走真实工具入口，验证命令出口限速真的生效。

不 mock、不改状态，只按平台自己的调度路径调用。
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mono.engine import agent

FAIL = []


def check(name, cond, extra=""):
    print(("PASS  " if cond else "FAIL  ") + name + ((" | " + str(extra)) if extra else ""))
    if not cond:
        FAIL.append(name)


# 走真实的工具调度：agent._HANDLERS["run_shell"]
def run_shell(command, cwd):
    return agent._HANDLERS["run_shell"]({"command": command, "cwd": str(cwd)}, "admin")


def run_python(code, cwd):
    return agent._HANDLERS["run_python"]({"code": code, "cwd": str(cwd)}, "admin")


CWD = ROOT / "data" / "workspace"
CWD.mkdir(parents=True, exist_ok=True)

print("--- 1. 工具层确实走了限速 ---")
r1 = run_shell("curl -s -o /dev/null https://e2e-pace.test/a", CWD)
check("run_shell 工具回执带 paced_ms", bool(r1.get("paced_ms")), r1.get("paced_ms"))

print("--- 2. 连续两条同主机命令之间有间隔 ---")
t0 = time.time()
run_shell("curl -s -o /dev/null https://e2e-pace2.test/a", CWD)
run_shell("curl -s -o /dev/null https://e2e-pace2.test/b", CWD)
gap = time.time() - t0
check("两条同主机 curl 留了间隔", gap >= 0.55, f"{gap:.3f}s")

print("--- 3. 不同主机之间不互相等待 ---")
# 用一批全新的主机名，并先清掉状态：
# 复用旧名字会吃到上一轮测试留下的限速状态，判定就不确定了。
for _host in ("e2e-hostA.test", "e2e-hostB.test", "e2e-hostC.test"):
    shell._HOST_LAST.pop(_host, None)
    shell._HOST_GAP.pop(_host, None)
t0 = time.time()
run_shell("curl -s -o /dev/null https://e2e-freshA.test/a", CWD)
run_shell("curl -s -o /dev/null https://e2e-freshB.test/a", CWD)
gap2 = time.time() - t0
check("不同主机不互相等待", gap2 < 0.5, f"{gap2:.3f}s")

print("--- 4. 普通命令完全不受影响 ---")
t0 = time.time()
r = run_shell("echo e2e-plain-command", CWD)
gap3 = time.time() - t0
check("普通命令照常执行", "e2e-plain-command" in str(r.get("stdout", "")), r.get("stdout"))
check("普通命令没有被限速", gap3 < 0.5, f"{gap3:.3f}s")

print("--- 5. run_python 同样限速 ---")
t0 = time.time()
run_python(
    "import urllib.request\nurllib.request.urlopen('https://e2e-py.test/a', timeout=8).read()\n",
    CWD,
)
run_python(
    "import urllib.request\nurllib.request.urlopen('https://e2e-py.test/b', timeout=8).read()\n",
    CWD,
)
gap4 = time.time() - t0
check("run_python 两条之间留了间隔", gap4 >= 0.55, f"{gap4:.3f}s")

print("--- 6. 输出是 WAF 拦截页时会被认出来 ---")
from mono.engine import shell

hit = shell._script_waf_hit(
    "HTTP/1.1 403 Forbidden\r\nServer: nginx\r\n\r\n<html><body>"
    + "您的请求存在安全风险，请完成验证。" * 6
    + "</body></html>",
    "",
)
check("拦截页被认出来", bool(hit), hit)

print("--- 7. 同一份命令被拦后原样重发被本地拦下 ---")
shell._BLOCKED_REPEATS.clear()
cmd = "curl -s -i https://e2e-repeat.test/x"
shell._BLOCKED_REPEATS[shell._command_fingerprint(cmd)] = (time.time(), 403)
rep = run_shell(cmd, CWD)
check("工具层返回 blocked", bool(rep.get("blocked")), rep.get("error"))
check("工具层带 waf_suspected", bool(rep.get("waf_suspected")), "")
check("工具层不再覆盖成「换个写法再试」", "换个写法再试" not in str(rep.get("retry_hint", "")), rep.get("retry_hint"))

print("--- 8. 编码载荷仍被识别为攻击特征 ---")
check("URL 编码 union select 认得出", bool(shell.aggressive_marker("https://a.test/x?id=1%20union%20select%201", "")), "")
check("URL 编码 script 认得出", bool(shell.aggressive_marker("https://a.test/x?q=%3cscript%3e", "")), "")

print("--- 9. 系统提示含新边界 ---")
src = (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8")
check("含「不主动触发目标的防护机制」", "不主动触发目标的防护机制" in src, "")
check("含「验证用最小无害载荷」", "验证用最小无害载荷" in src, "")
check("含「三个出口全都生效」", "三个出口全都生效" in src, "")

print()
print("=" * 56)
if FAIL:
    print(f"FAILED {len(FAIL)}:")
    for item in FAIL:
        print("  -", item)
    sys.exit(1)
print("ALL E2E CHECKS PASSED")
