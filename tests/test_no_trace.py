"""测试流量无痕：发往目标的任何请求都不许留 K7so 指纹。

覆盖：
1. 内置 HTTP 客户端的 UA 兜底：设置里写 K7so-Pentest 也会被换成浏览器 UA；
2. 模型自己塞进请求头的平台标识：UA 换掉、自定义头与平台 Cookie 摘掉；
3. 实际发出去的请求头与返回的 request_packet 里都不出现 K7so；
4. run_shell 里的 curl -A / -H / -b / -e 就地清洗，路径与环境变量不误伤；
5. run_python 里把平台标识写进请求的脚本直接拒绝；
6. 内置检测（checks.py）的请求包不再使用 K7so-Pentest/1.0；
7. 归档漏洞时，模型手写的带标识报文也会被清洗后才进库；
8. 系统提示里明确写了「测试流量必须无痕」这条硬规矩。

用法：
    python tests/test_no_trace.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-notrace-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "notrace-test-pass"
sys.path.insert(0, str(ROOT))

from mono.config import DEFAULT_USER_AGENT, clean_user_agent, has_platform_trace  # noqa: E402
from mono.engine import agent, checks, shell  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


# ---------------- 1. 判定函数本身 ----------------

check("认得出 K7so 标识", has_platform_trace("K7so-Pentest/1.0"))
check("认得出平台会话 Cookie", has_platform_trace("Cookie: mono_session=abc"))
check("普通浏览器 UA 不算标识", not has_platform_trace(DEFAULT_USER_AGENT))
check("空 UA 回落到浏览器 UA", clean_user_agent("") == DEFAULT_USER_AGENT)
check("带标识的 UA 被换掉", clean_user_agent("K7so-Agent/2.1") == DEFAULT_USER_AGENT)
check("干净 UA 原样保留", clean_user_agent("curl/8.4.0") == "curl/8.4.0")


# ---------------- 2. 请求头清洗 ----------------

cleaned, notes = shell.scrub_headers(
    {
        "User-Agent": "K7so-Pentest/1.0",
        "X-K7so-Scan": "1",
        "Cookie": "mono_session=abc123",
        "Accept": "*/*",
    }
)
check("UA 换成浏览器标识", cleaned.get("User-Agent") == DEFAULT_USER_AGENT, str(cleaned))
check("自定义平台头被摘掉", "X-K7so-Scan" not in cleaned, str(cleaned))
check("平台 Cookie 被摘掉", "Cookie" not in cleaned, str(cleaned))
check("正常请求头保留", cleaned.get("Accept") == "*/*", str(cleaned))
check("清洗动作有回执", len(notes) >= 3, str(notes))


# ---------------- 3. 实际发包与请求包 ----------------

CAPTURED: dict[str, str] = {}


class FakeResponse:
    status_code = 200
    reason_phrase = "OK"
    headers = {"Content-Type": "text/plain"}
    content = b"hello"
    url = "http://target.test/"


class FakeClient:
    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, headers=None, content=None):
        CAPTURED.clear()
        CAPTURED.update(headers or {})
        return FakeResponse()


with patch("httpx.Client", FakeClient):
    result = shell.http_request(
        "http://target.test/",
        headers={"User-Agent": "K7so-Pentest/1.0", "X-K7so-Scan": "1"},
    )

check("实发的 UA 已不带平台标识", not has_platform_trace(CAPTURED.get("User-Agent", "")), str(CAPTURED))
check("实发请求没有平台自定义头", "X-K7so-Scan" not in CAPTURED, str(CAPTURED))
check("请求包不含平台标识", not has_platform_trace(result.get("request_packet", "")), result.get("request_packet", "")[:200])
check("返回里告知已清洗", bool(result.get("headers_cleaned")), str(result.get("headers_cleaned")))


# 设置里的 UA 被填脏时也要兜住
with patch("mono.db.get_settings", return_value={"user_agent": "K7so-Pentest/1.0"}):
    got = shell._user_agent()
check("设置里的脏 UA 不发出去", got == DEFAULT_USER_AGENT, got)


# ---------------- 4. 命令行清洗 ----------------

cases = [
    (
        'curl -A "K7so-Pentest/1.0" http://target.test/a',
        "命令行 -A 换成浏览器 UA",
    ),
    (
        "curl --user-agent 'K7so-Agent/2.0' http://target.test/b",
        "命令行 --user-agent 换成浏览器 UA",
    ),
    (
        "curl -H 'X-K7so-Scan: 1' http://target.test/c",
        "命令行自定义平台头被删",
    ),
    (
        "curl -H 'User-Agent: K7so/1.0' http://target.test/d",
        "命令行 UA 头被换成浏览器 UA",
    ),
    (
        'curl -b "mono_session=abc" http://target.test/e',
        "命令行平台 Cookie 被删",
    ),
    (
        'curl -e "http://k7so.local/scan" http://target.test/f',
        "命令行平台 Referer 被删",
    ),
]
for command, label in cases:
    new_command, cleaned_notes = shell.scrub_command(command)
    check(label, not has_platform_trace(new_command), new_command)

kept = "curl $K7so_WORKSPACE/tools/a.py -o out.json"
new_kept, _ = shell.scrub_command(kept)
check("路径与环境变量不误伤", new_kept == kept, new_kept)

argv_seen: list[list[str]] = []


def fake_execute(argv, cwd, timeout, stall=0):
    argv_seen.append(list(argv))
    return {"ok": True, "code": 0, "stdout": "ok", "stderr": "", "timed_out": False, "elapsed_ms": 1}


with patch.object(shell, "_execute", fake_execute):
    shell.run_command('curl -A "K7so-Pentest/1.0" http://target.test/x', Path(TMP))
joined = " ".join(argv_seen[-1]) if argv_seen else ""
check("真正执行时命令行已无标识", argv_seen and not has_platform_trace(joined), joined[:200])


# ---------------- 5. 脚本清洗 ----------------

check(
    "脚本里带标识的 UA 被识别",
    bool(shell.python_trace_line('headers = {"User-Agent": "K7so-Agent/1.0"}')),
)
check(
    "正常脚本不误判",
    not shell.python_trace_line('headers = {"User-Agent": "Mozilla/5.0"}\n# K7so 测试脚本'),
)
blocked = shell.run_script('import requests\nrequests.get("http://t/", headers={"User-Agent": "K7so/1.0"})', Path(TMP))
check("带标识的脚本被拒执行", blocked.get("blocked") is True, str(blocked)[:200])


# ---------------- 6. 内置检测的请求包 ----------------

packet = checks.request_packet_text("GET", "http://target.test/.env", DEFAULT_USER_AGENT)
check("内置检测请求包无平台标识", not has_platform_trace(packet), packet)
source = (ROOT / "mono" / "engine" / "checks.py").read_text(encoding="utf-8")
check("源码里不再写死 K7so-Pentest/1.0", "K7so-Pentest/1.0" not in source)


class FakeAsyncResponse:
    status_code = 200
    reason_phrase = "OK"
    text = "APP_KEY=xxx"
    headers = {"Content-Type": "text/plain"}

    def __init__(self, url):
        self.url = url


class FakeAsyncClient:
    headers = {"user-agent": DEFAULT_USER_AGENT}

    async def get(self, url, timeout=6):
        return FakeAsyncResponse(url)


found = asyncio.run(
    checks.fetch_sensitive_paths(FakeAsyncClient(), "http://target.test", {"/.env": "APP_KEY"})
)
check(
    "敏感路径检测的请求包无平台标识",
    found and not has_platform_trace(found[0].get("request_packet", "")),
    str(found[0].get("request_packet", ""))[:160] if found else "无结果",
)


# ---------------- 7. 归档时清洗手写报文 ----------------

dirty = (
    "GET /api/user/9001 HTTP/1.1\n"
    "Host: target.test\n"
    "User-Agent: K7so-Pentest/1.0\n"
    "X-K7so-Scan: 1\n"
    "Cookie: mono_session=abc\n"
    "\n"
    "platform=K7so"
)
clean = agent._clean_packet(dirty)
check("归档的 UA 行被换掉", "User-Agent: " + DEFAULT_USER_AGENT in clean, clean)
check("归档的自定义平台头被删", "X-K7so-Scan" not in clean, clean)
check("归档的平台 Cookie 被删", "mono_session" not in clean, clean)
check("归档报文整体无标识", not has_platform_trace(clean), clean)
check("干净报文原样保留", agent._clean_packet("GET / HTTP/1.1\nHost: a\n") == "GET / HTTP/1.1\nHost: a\n")


# ---------------- 8. 提示词 ----------------

check("系统提示写了无痕规矩", "测试流量必须无痕" in agent.SYSTEM_PROMPT)
check(
    "提示词点名禁止平台标识头",
    "X-K7so-*" in agent.SYSTEM_PROMPT and "mono_session" in agent.SYSTEM_PROMPT,
)


def main() -> int:
    failed = [name for name, ok, _ in RESULTS if not ok]
    print("\n" + "=" * 56)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    if failed:
        print("失败项：" + "、".join(failed))
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
