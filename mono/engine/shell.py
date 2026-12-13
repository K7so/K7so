"""命令执行能力：真的能动手，而不只是查平台自己的数据。

三件事：
    run_command / run_script  —— shell 与 Python，拿得到 stdout、stderr、退出码；
    http_request             —— 内置 HTTP 客户端，等价 curl，并顺手给出请求包/响应包；
    urls_in_text             —— 从命令里挑出目标地址，供上层做留痕与展示。

安全边界：只拦「明确不可逆破坏」的命令（格式化、删除系统目录、关机、改引导），
输出统一截断，超时统一 kill，不留下挂起的子进程。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from ..config import DEFAULT_USER_AGENT, clean_user_agent, env, has_platform_trace

# ---------------- 限速留痕 ----------------
# 限速在后台悄悄生效，用户看到的只是「变慢了」。没有留痕的话，
# 用户只知道平台慢，不知道是限速在起作用，也没法判断该不该等。
# 这里把每次限速的决定记成一行 JSONL，毫秒级时间戳，便于回看与排障。
PACE_LOG = env("PACE_LOG_PATH", "").strip()
_PACE_LOG_LOCK = threading.Lock()


def _pace_log(event: str, key: str, gap_ms: int, waited_ms: int = 0, extra: str = "") -> None:
    """记一行限速日志；写失败不影响主流程（限速比留痕重要）。"""
    if not PACE_LOG:
        return
    row = {
        "ts": time.time(),
        "event": event,
        "host": key,
        "gap_ms": gap_ms,
        "waited_ms": waited_ms,
        "extra": extra,
    }
    try:
        with _PACE_LOG_LOCK:
            with open(PACE_LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


MAX_OUTPUT_CHARS = int(env("CMD_OUTPUT_CHARS", "18000"))
# 一条命令能跑多久：默认放到跟卡死阈值同一个量级（300 秒），
# 真正的止损靠「多久没有新输出」来判断，而不是一刀切的总时长——
# 边跑边出输出的长任务（扫描、批量探测）不该被总时长掐死。
DEFAULT_TIMEOUT = int(env("CMD_TIMEOUT", "300"))
MAX_TIMEOUT = int(env("CMD_TIMEOUT_MAX", "900"))
# 连续多久没有新输出就判定卡死（与 agent 的步骤看门狗同一个口径）
STALL_SECONDS = int(env("STEP_STALL_SECONDS", "300"))
HTTP_BODY_CHARS = int(env("HTTP_BODY_CHARS", "14000"))
PACKET_CHARS = int(env("HTTP_PACKET_CHARS", "6000"))

# 这些命令不可能"只读验证"能用到，做了就是不可逆破坏：直接拒绝，不执行、不弹确认
BLOCKED_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"rm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+/(\s|$|\*)", "删除根目录"),
    (r"rm\s+-rf?\s+/(\s|$)", "删除根目录"),
    (r"\bmkfs(\.\w+)?\b", "格式化文件系统"),
    (r"\bdiskpart\b", "磁盘分区操作"),
    (r"format\s+[a-zA-Z]:", "格式化磁盘"),
    (r"\bshutdown\b", "关机"),
    (r"\breboot\b|\bpoweroff\b|\bhalt\b", "重启/关机"),
    (r"\bdel\s+/[a-zA-Z]*[sf][a-zA-Z]*\s+[a-zA-Z]:\\", "删除系统盘文件"),
    (r"\brd\s+/s\s+/q\s+[a-zA-Z]:\\?\s*$", "删除系统盘目录"),
    (r"remove-item\s+.*-recurse.*-force.*[a-zA-Z]:\\(\s|$)", "删除系统盘目录"),
    (r":\s*\(\s*\)\s*\{.*\};\s*:", "fork 炸弹"),
    (r"\breg\s+delete\s+hklm", "删除系统注册表"),
    (r"\bvssadmin\s+delete\b", "删除卷影副本"),
    (r"\bbcdedit\b", "修改启动配置"),
    (r"chmod\s+-R\s+777\s+/\s*$", "全盘权限放开"),
    (r">\s*/dev/sd[a-z]", "直写磁盘设备"),
)

# 这类命令不是「破坏」，是「会把这一轮卡死」：它们在 Windows 上失败时弹的是系统模态
# 对话框（「找不到网络路径」那种），进程不退出、也不输出，那一行进度就一直挂着，
# 用户看到的就是「一直卡这」。对只读验证也没用，直接拒掉并说清怎么替代。
HANG_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\\\\[a-zA-Z0-9._-]+\\", "访问网络共享路径"),
    (r"\bnet\s+(use|view)\b", "挂载或枚举网络共享"),
    (r"\bexplorer(\.exe)?\b", "调起资源管理器"),
    (r"\bstart\s+\\\\", "用 ShellExecute 打开网络路径"),
)

# 命令里出现这些就意味着在读凭据文件：和 read_file 一样要先问用户
SENSITIVE_SHELL_HINTS: tuple[str, ...] = (
    ".env",
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".git-credentials",
    ".npmrc",
    ".netrc",
    ".htpasswd",
    "credentials",
    "shadow",
    "/etc/passwd",
    "wallet.dat",
)

URL_PATTERN = re.compile(r"https?://[^\s\"'`<>|;]+", re.I)
# curl/wget 里常见的不带协议的写法：curl example.com、curl -X POST 1.2.3.4:8080
BARE_HOST_PATTERN = re.compile(
    r"(?:^|\s)(?:curl|wget|nmap|nc|http|https)\s+(?:-\S+\s+)*([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}(?::\d+)?)",
    re.I,
)


def shell_prefix() -> list[str]:
    """真正执行命令的解释器；可用 K7so_SHELL 覆盖（例如 pwsh -Command），兼容旧的 MONO_SHELL。"""
    override = (env("SHELL") or "").strip()
    if override:
        return override.split()
    if os.name == "nt":
        return ["cmd", "/d", "/c"]
    return ["/bin/sh", "-c"]


def _decode(data: bytes) -> str:
    if not data:
        return ""
    for encoding in ("utf-8", "gbk", "utf-16", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _clip(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    """输出太长时保留头尾：开头有命令回显，结尾有报错。"""
    if len(text) <= limit:
        return text, False
    head = limit * 2 // 3
    tail = limit - head
    return text[:head] + f"\n…（中间省略 {len(text) - limit} 字符）…\n" + text[-tail:], True


# 删除类动作：不直接拒绝，交给上层问一次（用户可以在「操作询问」里关掉这项）
DELETE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"(?:^|[\s;&|(`])rm\s+(?:-[^\s]+\s+)*[^\s-]", "删除文件或目录"),
    (r"(?:^|[\s;&|(`])rmdir\s", "删除目录"),
    (r"(?:^|[\s;&|(`])rd\s+(?:/[a-z]\s+)*[^\s]", "删除目录"),
    (r"(?:^|[\s;&|(`])unlink\s", "删除文件"),
    (r"(?:^|[\s;&|(`])shred\s", "粉碎文件"),
    (r"\bgit\s+clean\b", "清理工作区文件"),
    (r"\bfind\b[^\n]*-delete\b", "批量删除文件"),
    (r"\bdrop\s+(?:table|database|schema)\b", "删库删表"),
    (r"\btruncate\s+table\b", "清空数据表"),
    (r"\bdelete\s+from\s+\w+", "删除数据记录"),
)

# Windows cmd 的删除命令，只在 shell 里判定（Python 代码里的 `del x` 是删变量，不算）
SHELL_DELETE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"(?:^|[\s;&|(`])del(?:ete)?\s", "删除文件"),
    (r"(?:^|[\s;&|(`])erase\s", "删除文件"),
    (r"(?:^|[\s;&|(`])deltree\s", "删除目录"),
    (r"\bremove-item\b", "删除文件"),
)

# Python 代码里的删除动作
PY_DELETE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bshutil\.rmtree\b", "删除目录"),
    (r"\bos\.(?:remove|unlink|rmdir|removedirs)\b", "删除文件"),
    (r"\.unlink\s*\(", "删除文件"),
    (r"\bsubprocess\.[a-z]+\([^)]*\brm\b", "删除文件"),
)


def blocked_reason(command: str) -> str:
    text = str(command or "")
    for pattern, label in HANG_PATTERNS:
        if re.search(pattern, text, re.I):
            return (
                f"这条命令会{label}，Windows 上会弹系统对话框把这一轮卡死，平台不执行。"
                "要读本机文件就写本机路径；要读目标侧的东西用 http_request。"
            )
    for pattern, label in BLOCKED_PATTERNS:
        if re.search(pattern, text, re.I):
            return f"这条命令属于「{label}」，会造成不可逆破坏，平台不会执行"
    return ""


def delete_reason(command: str, kind: str = "shell") -> str:
    """命令/脚本里是否包含删除动作；返回中文说明，空字符串表示没有。

    kind: shell 走完整命令规则，python 只看代码里的删除调用。
    """
    text = str(command or "")
    patterns = list(DELETE_PATTERNS)
    patterns += PY_DELETE_PATTERNS if kind == "python" else SHELL_DELETE_PATTERNS
    for pattern, label in patterns:
        if re.search(pattern, text, re.I):
            return label
    return ""


def touches_sensitive_file(command: str) -> bool:
    text = str(command or "").lower()
    return any(hint in text for hint in SENSITIVE_SHELL_HINTS)


def urls_in_text(command: str) -> list[str]:
    """从命令/脚本里挑出目标地址（留痕与展示用，授权已由免责声明覆盖）。"""
    text = str(command or "")
    found = [match.group(0).rstrip(".,;)") for match in URL_PATTERN.finditer(text)]
    found += [f"http://{match.group(1)}" for match in BARE_HOST_PATTERN.finditer(text)]
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique[:20]


def _python_bin() -> str:
    """平台自己就跑在虚拟环境里，直接用这个解释器，环境一定是对的。"""
    return sys.executable or ("python" if os.name == "nt" else "python3")


PY_DIRECT = re.compile(r"^\s*(?:python3?|py)(?:\.exe)?(\s+.*)?$", re.I | re.S)
SHELL_CHARS = ("&", "|", ">", "<", "%", "!")


def _strip_quotes(text: str) -> str:
    value = str(text or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _direct_argv(command: str) -> list[str] | None:
    """`python x.py` 这类不经过 shell，直接起解释器：引号、路径、编码都不会被 cmd 吃掉。"""
    match = PY_DIRECT.match(command)
    if not match:
        return None
    rest = (match.group(1) or "").strip()
    if rest and any(char in rest for char in SHELL_CHARS):
        return None  # 带管道/重定向/变量展开，还是交给 shell
    if not rest:
        return [_python_bin()]
    try:
        parts = shlex.split(rest, posix=(os.name != "nt"))
    except ValueError:
        return None
    if os.name == "nt":
        parts = [_strip_quotes(part) for part in parts]
    return [_python_bin(), *parts]


def _env_for(cwd: Path) -> dict[str, str]:
    environ = os.environ.copy()
    environ.setdefault("PYTHONIOENCODING", "utf-8")
    environ.setdefault("PYTHONUTF8", "1")
    environ["K7so_WORKSPACE"] = str(cwd)
    # 让命令里直接写 python / pip 时也用平台解释器
    scripts = Path(_python_bin()).parent
    if scripts.is_dir():
        environ["PATH"] = str(scripts) + os.pathsep + environ.get("PATH", "")
    return environ


# 正在跑的子进程：用户点「停止」时把它们一起收掉，别让 curl / nmap 在后台继续跑
_RUNNING: "set[subprocess.Popen]" = set()
_RUNNING_LOCK = threading.Lock()


def terminate_all() -> int:
    """终止所有仍在运行的命令与脚本，返回被终止的进程数。"""
    with _RUNNING_LOCK:
        procs = list(_RUNNING)
    killed = 0
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.kill()
                killed += 1
        except OSError:
            continue
    return killed


def _kill_tree(proc: subprocess.Popen) -> None:
    """掐掉一个进程；Windows 上连带子进程（python 起的 curl / 子脚本）一起收。

    只 kill 父进程的话，子进程会被留下继续跑，既占资源又让控制台一直「没结束」。
    """
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except OSError:
        pass


def _execute(argv: list[str], cwd: Path, timeout: int, stall: int = 0) -> dict[str, Any]:
    """跑一个子进程，同时盯着它「还在不在动」。

    两把尺子：
    - **总时长** ``timeout``：硬上限，到点收；
    - **静默时长** ``stall``：连续这么久一个字节输出都没有、进程却还活着，判卡死。

    之所以要分开：一条边跑边打印的扫描命令跑 5 分钟是正常的，一条 20 秒没反应的
    命令基本就是卡住了。以前只有「总时长」一个开关，短了会误杀长任务，长了会干等。
    """
    started = time.time()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_env_for(cwd),
            creationflags=flags,
        )
    except FileNotFoundError as exc:
        return {"ok": False, "error": f"解释器不可用：{exc}", "timeout": False}
    except OSError as exc:
        return {"ok": False, "error": f"启动失败：{exc}", "timeout": False}
    with _RUNNING_LOCK:
        _RUNNING.add(proc)

    buffers: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    guard = threading.Lock()
    last_output = {"at": time.time()}

    def pump(stream: Any, slot: str) -> None:
        try:
            while True:
                # read1 才是「有多少拿多少」；read(n) 会一直等够 n 字节，
                # 那样少量输出就记不到，活动检测会误判成卡死
                block = stream.read1(65536) if hasattr(stream, "read1") else stream.read(4096)
                if not block:
                    break
                with guard:
                    buffers[slot].extend(block)
                    last_output["at"] = time.time()
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    readers = [
        threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True),
        threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True),
    ]
    for reader in readers:
        reader.start()

    stall_limit = float(stall or STALL_SECONDS)
    timed_out = False
    stalled = False
    try:
        while True:
            if proc.poll() is not None:
                break
            now = time.time()
            if now - started > timeout:
                timed_out = True
                _kill_tree(proc)
                break
            with guard:
                quiet = now - last_output["at"]
            # 进程还活着却一直没有新输出：这不叫「在跑」，叫卡住
            if quiet > stall_limit:
                stalled = True
                _kill_tree(proc)
                break
            time.sleep(0.2)
    finally:
        for reader in readers:
            reader.join(timeout=5)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        with _RUNNING_LOCK:
            _RUNNING.discard(proc)
    out = bytes(buffers["out"])
    err = bytes(buffers["err"])
    code = proc.returncode
    return {
        "ok": True,
        "code": code,
        "stdout": _decode(out),
        "stderr": _decode(err),
        "timed_out": timed_out,
        "stalled": stalled,
        "killed": (code is not None and code < 0 and not timed_out and not stalled),
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def run_command(command: str, cwd: Path, timeout: int = 0) -> dict[str, Any]:
    """执行一条 shell 命令。cwd 由调用方保证存在。"""
    command = str(command or "").strip()
    if not command:
        return {"ok": False, "error": "command 不能为空"}
    # 命令里写死的平台 UA / 标识头先摘掉，再谈安全边界
    command, scrubbed = scrub_command(command)
    reason = blocked_reason(command)
    if reason:
        return {"ok": False, "blocked": True, "error": reason}
    limit = min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT)
    limit = max(5, limit)
    # 同一份命令刚被 WAF 拦过：原样重发只会把封禁时间续上，直接拦在本地
    repeat = _command_blocked_repeat(command)
    if repeat:
        return repeat
    # 命令里要打的主机先按同一套规则限速。
    # 不限速的话，模型连续几条 curl 就能把同一主机打成高频——WAF 眼里就是扫描器，
    # IP 被封之后整台机器都打不动了。
    paced_ms = 0
    aggressive = ""
    host_keys: list[str] = []
    if command_targets_http(command):
        paced_ms, aggressive = _pace_command_targets(command)
        host_keys = _script_host_keys(command)
    argv = _direct_argv(command) or [*shell_prefix(), command]
    result = _execute(argv, cwd, limit)
    if not result.get("ok"):
        return result
    stdout, cut_out = _clip(result["stdout"])
    stderr, cut_err = _clip(result["stderr"])
    # 输出里是 WAF 拦截页：同样计入该主机的连续被拦次数，阶梯退避
    waf_reason = _script_waf_hit(result["stdout"], result["stderr"])
    slow_ms = 0
    if waf_reason and host_keys:
        slow_ms = _note_command_waf(host_keys[0], waf_reason)
        _BLOCKED_REPEATS[_command_fingerprint(command)] = (time.time(), 403)
    elif host_keys:
        _clear_command_waf(host_keys[0])
    payload: dict[str, Any] = {
        "ok": result["code"] == 0,
        "command": command,
        "cwd": str(cwd),
        "exit_code": result["code"],
        "elapsed_ms": result["elapsed_ms"],
        "stdout": stdout,
        "stderr": stderr,
        "truncated": cut_out or cut_err,
    }
    if paced_ms:
        payload["paced_ms"] = paced_ms
    if aggressive:
        payload["aggressive_payload"] = aggressive
    if waf_reason:
        payload["waf_suspected"] = True
        payload["waf_reason"] = waf_reason
        if slow_ms:
            payload["slow_down_ms"] = slow_ms
        payload["retry_hint"] = (
            f"{waf_reason}。平台已把对该主机的请求间隔放大到 {slow_ms / 1000:.1f} 秒。"
            "别再原样重发，也别用编码变体重放——双重 URL / Unicode / Base64 这类只会让 WAF 更快封 IP："
            "先用普通 GET 确认入口现在是否可达，再换一个真正不同的验证思路；"
            "连续两次被拦就把这项记 blocked，写清「被 WAF 拦截」，这算有结论。"
        )
    if result["timed_out"]:
        payload["ok"] = False
        payload["timed_out"] = True
        payload["error"] = f"命令超过 {limit} 秒未结束，已终止（可调大 timeout 重试一次）"
    elif result.get("stalled"):
        # 进程还活着但一直没有输出：这不是「在跑」，是卡住了，别再干等
        payload["ok"] = False
        payload["stalled"] = True
        quiet = int((result["elapsed_ms"] or 0) / 1000)
        payload["error"] = (
            f"命令连续 {STALL_SECONDS} 秒没有任何输出（跑了 {quiet} 秒仍无新进展），"
            "已判定卡死并终止；换个参数或缩短范围重试一次"
        )
    elif result["code"] != 0:
        payload["error"] = f"命令退出码 {result['code']}，看 stderr"
    payload["hint"] = "命令已真实执行；需要看完整输出时把结果写进文件再分段读取。"
    if scrubbed:
        payload["request_cleaned"] = scrubbed
        payload["hint"] = (
            "命令已真实执行；其中的平台 UA / 标识头已被平台摘掉（测试流量不能留平台痕迹）。"
            "需要看完整输出时把结果写进文件再分段读取。"
        )
    return payload


def run_script(code: str, cwd: Path, timeout: int = 0, interpreter: str = "") -> dict[str, Any]:
    """跑一段 Python：写进工作目录临时文件后执行，报错行号与 traceback 都能拿到。"""
    code = str(code or "")
    if not code.strip():
        return {"ok": False, "error": "code 不能为空"}
    trace = python_trace_line(code)
    if trace:
        return {
            "ok": False,
            "blocked": True,
            "error": (
                f"脚本把平台标识写进了请求：{trace}。测试流量不能带平台痕迹——"
                "把 User-Agent 换成目标站点正常的浏览器 UA，去掉 X-K7so-* 这类自定义头与平台 Cookie，"
                "再重新执行。"
            ),
        }
    reason = blocked_reason(code)
    if reason:
        return {"ok": False, "blocked": True, "error": reason}
    limit = max(5, min(int(timeout or DEFAULT_TIMEOUT), MAX_TIMEOUT))
    # 同一份脚本刚被 WAF 拦过：原样重发只会续上封禁
    repeat = _command_blocked_repeat(code, code)
    if repeat:
        return repeat
    # 脚本里要打的主机同样按主机限速（run_python 也是一个绕开 http_request 的口子）
    paced_ms = 0
    aggressive = ""
    host_keys: list[str] = []
    if command_targets_http(code):
        paced_ms, aggressive = _pace_command_targets(code)
        host_keys = _script_host_keys(code)
    tmp_dir = cwd / ".mono_tmp"
    try:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".py", dir=str(tmp_dir), delete=False, encoding="utf-8"
        )
        with handle:
            handle.write(code)
        script = Path(handle.name)
    except OSError as exc:
        return {"ok": False, "error": f"临时脚本写入失败：{exc}"}
    try:
        result = _execute([interpreter or _python_bin(), str(script)], cwd, limit)
    finally:
        try:
            script.unlink()
        except OSError:
            pass
    if not result.get("ok"):
        return result
    stdout, cut_out = _clip(result["stdout"])
    stderr, cut_err = _clip(result["stderr"])
    # 输出里是 WAF 拦截页：同样计入该主机的连续被拦次数，阶梯退避
    waf_reason = _script_waf_hit(result["stdout"], result["stderr"])
    slow_ms = 0
    if waf_reason and host_keys:
        slow_ms = _note_command_waf(host_keys[0], waf_reason)
        _BLOCKED_REPEATS[_command_fingerprint(code, code)] = (time.time(), 403)
    elif host_keys:
        _clear_command_waf(host_keys[0])
    payload: dict[str, Any] = {
        "ok": result["code"] == 0,
        "exit_code": result["code"],
        "elapsed_ms": result["elapsed_ms"],
        "stdout": stdout,
        "stderr": stderr,
        "truncated": cut_out or cut_err,
    }
    if paced_ms:
        payload["paced_ms"] = paced_ms
    if aggressive:
        payload["aggressive_payload"] = aggressive
    if waf_reason:
        payload["waf_suspected"] = True
        payload["waf_reason"] = waf_reason
        if slow_ms:
            payload["slow_down_ms"] = slow_ms
        payload["retry_hint"] = (
            f"{waf_reason}。平台已把对该主机的请求间隔放大到 {slow_ms / 1000:.1f} 秒。"
            "别再原样重发，也别用编码变体重放——双重 URL / Unicode / Base64 这类只会让 WAF 更快封 IP："
            "先用普通 GET 确认入口现在是否可达，再换一个真正不同的验证思路；"
            "连续两次被拦就把这项记 blocked，写清「被 WAF 拦截」，这算有结论。"
        )
    if result["timed_out"]:
        payload["ok"] = False
        payload["timed_out"] = True
        payload["error"] = f"脚本运行超过 {limit} 秒，已终止"
    elif result.get("stalled"):
        payload["ok"] = False
        payload["stalled"] = True
        payload["error"] = (
            f"脚本连续 {STALL_SECONDS} 秒没有任何输出（跑了 {int((result['elapsed_ms'] or 0) / 1000)} 秒仍无新进展），"
            "已判定卡死并终止；多半是卡在网络请求或死循环上，改小范围再试"
        )
    elif result["code"] != 0:
        payload["error"] = f"脚本退出码 {result['code']}，看 stderr 的 traceback"
    return payload


def _raw_request(method: str, url: str, headers: dict[str, str], body: bytes | None) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
    for key, value in headers.items():
        if key.lower() in ("host", "content-length"):
            continue
        lines.append(f"{key}: {value}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    head = "\r\n".join(lines)
    text = head + "\r\n\r\n"
    if body:
        text += body[:4000].decode("utf-8", errors="replace")
    return text


def _raw_response(status: int, reason: str, headers: dict[str, str], body: str) -> str:
    lines = [f"HTTP/1.1 {status} {reason}".rstrip()]
    for key, value in headers.items():
        lines.append(f"{key}: {value}")
    return "\r\n".join(lines) + "\r\n\r\n" + body


def _user_agent() -> str:
    """内置 HTTP 客户端用的 UA：跟随「平台设置」里的 user_agent，没配就用浏览器默认值。

    设置里如果被填成带平台标识的值（例如 K7so-Pentest/1.0），一律换回浏览器 UA——
    发往目标的请求不能把「我是谁」写在自己头上。
    """
    try:
        from ..db import get_settings

        value = str(get_settings().get("user_agent") or "").strip()
    except Exception:
        value = ""
    return clean_user_agent(value)


# ---- 目标站前的 WAF：别把「扫描器」写在脸上 -------------------------------
# WAF 抓两类特征：频率（同一 IP 每秒好几个请求）和指纹（裸客户端头、
# 经典敏感路径、同一载荷反复换编码重放）。平台这边能做的不是「绕」，
# 而是「像人一样慢慢看」：补齐浏览器每次都会带的基础头、同一主机留间隔、
# 被拦之后自动降速并明确停手。这三件事都不会降低验证效果，只是不再自找封禁。
BASELINE_HEADERS = {
    "Accept": "*/*",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "Cache-Control": "no-cache",
}
GAP_DEFAULT = float(env("HTTP_GAP_MS", "600")) / 1000.0
GAP_MAX = float(env("HTTP_GAP_MAX_MS", "5000")) / 1000.0
# 同一份载荷被 WAF 拦下后，这段时间内不再原样重发
WAF_REPEAT_WINDOW = float(env("WAF_REPEAT_WINDOW", "90"))

_HOST_GAP: dict[str, float] = {}
_HOST_LAST: dict[str, float] = {}
_HOST_WAF_AT: dict[str, float] = {}
_BLOCKED_REPEATS: dict[str, tuple[float, int]] = {}
# 同一主机连续被 WAF 拦的次数：用来阶梯退避，拦得越多间隔拉得越长
_HOST_STRIKES: dict[str, int] = {}
# 同一主机的限速状态跨线程共享（两个模型并行跑、各自发线程）。
# 没有这把锁时，两边同时读到同一个 _HOST_LAST，间隔被算成 0，
# 于是同一秒里对同一主机打出好几个请求——WAF 看到的就是「扫描器」。
_PACE_LOCK = threading.Lock()

WAF_HEADER_HINTS = (
    "cf-ray", "cf-cache-status", "x-sucuri", "x-waf", "x-ccdn",
    "bigip", "akamai", "safedog", "yunsuo", "wzws",
)
WAF_BODY_HINTS = (
    "访问被拒绝", "请求被拦截", "您的请求存在安全风险", "请完成验证",
    "安全狗", "云锁", "web应用防火墙", "cloudflare", "sucuri",
    "request blocked", "access denied", "the requested url was rejected",
    "not acceptable",
)


def request_gap() -> float:
    """同一主机两次请求之间的最小间隔（秒）：跟随「平台设置」，没配就用默认 0.6 秒。"""
    try:
        from ..db import get_settings

        raw = get_settings().get("request_gap")
        value = float(raw) if raw not in (None, "") else GAP_DEFAULT
    except Exception:
        value = GAP_DEFAULT
    return max(0.0, min(value, 5.0))


def _host_key(url: str) -> str:
    parts = urlparse(str(url or ""))
    return f"{parts.scheme}://{parts.netloc}".lower() or str(url or "")


def _pace(key: str) -> int:
    """按主机限速；被 WAF 拦过的主机自动用更长的间隔，十分钟后自动恢复。返回当前间隔毫秒。

    锁覆盖「算间隔 → 睡 → 记时间」整段：两栏两个模型同时发请求时，
    不加锁会出现两边的 sleep 都算出「不用等」，同一秒打出好几个包。
    """
    with _PACE_LOCK:
        gap = max(request_gap(), _HOST_GAP.get(key, 0.0))
        now = time.time()
        last_waf = _HOST_WAF_AT.get(key)
        if last_waf and now - last_waf > 600:
            _HOST_GAP.pop(key, None)
            _HOST_WAF_AT.pop(key, None)
            gap = request_gap()
        waited = 0.0
        wait = gap - (now - _HOST_LAST.get(key, 0.0))
        if wait > 0:
            waited = min(wait, GAP_MAX)
            time.sleep(waited)
        _HOST_LAST[key] = time.time()
        if waited > 0:
            _pace_log("paced", key, int(gap * 1000), int(waited * 1000))
        return int(gap * 1000)


def waf_signal(status: int, headers: dict[str, str], body_text: str) -> str:
    """这次响应是不是 WAF / 限流挡的？返回一句人话原因，没认出来就是空串。"""
    if status == 429:
        return "返回 429，被按频率限流"
    if int(status or 0) < 400:
        return ""
    head = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    for hint in WAF_HEADER_HINTS:
        if hint in head:
            return f"响应头里有 {hint}，是 WAF 的标识"
    body = str(body_text or "")[:4000].lower()
    for hint in WAF_BODY_HINTS:
        if hint in body:
            return f"响应体是拦截页（命中「{hint}」）"
    return ""


def _slow_down(key: str, factor: float) -> int:
    """被拦之后把该主机的请求间隔放大，返回新的间隔毫秒。"""
    with _PACE_LOCK:
        gap = max(request_gap(), _HOST_GAP.get(key, 0.0)) * factor
        _HOST_GAP[key] = min(max(gap, 0.8), GAP_MAX)
        return int(_HOST_GAP[key] * 1000)


# 请求本身长得像攻击包时，先自己把节奏降下来，再发出去。
# WAF 对「同一个 IP 短时间内密集出现攻击特征」几乎都会直接升级封禁，
# 而这类请求就算没被拦，也说明我们在用最笨的方式打同一个入口。
AGGRESSIVE_PATTERNS = (
    (r"(?i)union\s+(all\s+)?select", "UNION SELECT"),
    (r"(?i)\b(select|insert|update|delete)\b.{0,40}\bfrom\b", "SQL 关键字组合"),
    (r"(?i)'\s*or\s*'?1'?\s*=\s*'?1", "永真条件"),
    (r"(?i)'\s*or\s*1\s*=\s*1", "永真条件"),
    (r"(?i)\bor\b\s+1\s*=\s*1", "永真条件"),
    (r"(?i)<\s*script", "script 标签"),
    (r"(?i)javascript\s*:", "javascript 协议"),
    (r"(?i)\.\./\.\./", "目录穿越"),
    (r"(?i)(%2e%2e%2f|%252e%252e)", "编码后的目录穿越"),
    (r"(?i)/etc/passwd", "敏感文件"),
    (r"(?i)cmd=|/bin/sh|/bin/bash", "命令执行"),
    (r"(?i)sleep\s*\(\s*\d+\s*\)|benchmark\s*\(", "时间盲注"),
    (r"(?i)waitfor\s+delay", "时间盲注"),
    (r"(?i)<\s*img[^>]+onerror\s*=", "事件型 XSS"),
)
# 带这些特征的请求，间隔至少是这个倍数
AGGRESSIVE_FACTOR = 3.0


def _percent_decode(text: str) -> str:
    """把 %XX 解开（最多解两轮，够应付 %2520 这类双层编码）。

    只用来做特征识别，不改真正发出去的请求。
    """
    value = str(text or "")
    for _ in range(2):
        try:
            decoded = unquote(value, errors="replace")
        except Exception:
            return value
        if decoded == value:
            break
        value = decoded
    return value


def aggressive_marker(url: str = "", body: str = "") -> str:
    """这个请求是不是一眼就看出是攻击包？返回命中的特征名，正常请求返回空串。"""
    text = f"{url}\n{body}"
    # 编码过的载荷也要认：%20union%20select、%3cscript%3e 这类是绕过特征识别的标准手法，
    # 只看原文的话，攻击者改个编码就能把平台的降速提示绕过去。
    decoded = _percent_decode(text)
    for pattern, label in AGGRESSIVE_PATTERNS:
        if re.search(pattern, text) or (decoded != text and re.search(pattern, decoded)):
            return label
    return ""


def _paced_interval(key: str, url: str = "", body: str = "") -> tuple[int, str]:
    """算出这次请求该用的间隔：被 WAF 拦过的主机更慢，攻击特征请求再更慢。"""
    marker = aggressive_marker(url, body)
    if not marker:
        return _pace(key), ""
    # 攻击特征分支也要持锁：两栏两个模型同时发，
    # 不加锁时两边都算出「已经过了间隔」，同一秒打出两个包——WAF 看到的就是扫描器。
    with _PACE_LOCK:
        base = max(request_gap(), _HOST_GAP.get(key, 0.0))
        gap = min(base * AGGRESSIVE_FACTOR, GAP_MAX)
        now = time.time()
        wait = gap - (now - _HOST_LAST.get(key, 0.0))
        if wait > 0:
            time.sleep(min(wait, GAP_MAX))
        _HOST_LAST[key] = time.time()
        return int(gap * 1000), marker


# ---------------- 命令/脚本里发 HTTP 的出口也要限速 ----------------
# 只在 http_request 里限速是不够的：模型完全可以写
#   run_shell: curl -s https://target/a
#   run_shell: curl -s https://target/b
# 来绕开节奏——提示词说了别这么干，但那是「建议」，不是「约束」。
# 一旦模型这么干，WAF 看到的就是一台毫无节奏的扫描器，IP 很快就被封。
# 所以这里在命令/脚本执行前，把里面要访问的主机按同一套规则限速；
# 执行后如果输出是 WAF 拦截页，同样计入该主机的连续被拦次数并阶梯退避。
_COMMAND_HTTP_HINT = (
    "curl", "wget", "requests.", "httpx.", "urllib", "http://", "https://",
)


def command_targets_http(command: str) -> bool:
    """这条命令 / 脚本里有没有发 HTTP 请求（只是判断，不解析目标）。"""
    blob = str(command or "").lower()
    return any(word in blob for word in _COMMAND_HTTP_HINT)


def _script_host_keys(command: str) -> list[str]:
    """从命令 / 脚本里取出要访问的主机（去重，保持出现顺序）。"""
    keys: list[str] = []
    for url in urls_in_text(command):
        key = _host_key(url)
        if key and key not in keys:
            keys.append(key)
    return keys


def _command_payloads(command: str) -> tuple[list[str], str]:
    """从命令里拆出「真正会发到服务器上的东西」：请求地址 + 请求体。

    只看 URL 和 `-d` / `--data` 后面引号里的内容。
    整条命令都当载荷去匹配攻击特征会误判：
    比如 `grep -i delete from backup.sql` 里根本没有攻击请求，
    却会被当成 SQL 关键字组合而降速。
    """
    text = str(command or "")
    urls = urls_in_text(text)
    # 引号里整段带地址的也算：普通 URL 正则在空格处就断了，
    # `curl "https://x/a?id=1 union select 1,2"` 会被截成 `https://x/a?id=1`，
    # 后面的攻击特征就整个丢掉。引号里的整段才是真正发出去的地址。
    for match in re.finditer(r"(['\"])(.*?)\1", text, re.S):
        quoted = match.group(2)
        if "://" in quoted and quoted not in urls:
            urls.append(quoted)
    body_parts: list[str] = []
    for match in re.finditer(
        r"(?:-d|--data(?:-binary|-raw)?)\s+(['\"])(.*?)\1", text, re.S
    ):
        body_parts.append(match.group(2))
    return urls, "\n".join(body_parts)


def _script_waf_hit(stdout: str, stderr: str) -> str:
    """命令输出里是不是 WAF 的拦截页？认出来就返回原因，认不出返回空串。"""
    blob = f"{stdout}\n{stderr}".lower()
    if not blob.strip():
        return ""
    # 只在够长的文本里找：短输出里的偶然字样不算拦截
    if len(blob) < 40:
        return ""
    for hint in WAF_BODY_HINTS:
        if hint in blob:
            return f"命令输出里出现拦截页特征（命中「{hint}」）"
    # 403 / 429 不能光看数字：JSON 里出现 "code": 403 或者订单号里有 403 都很常见。
    # 只有带上状态行的语境才算被拦。
    for pattern, label in (
        (r"http/[\d.]+\s+403", "HTTP 状态行是 403"),
        (r"\b403\s+forbidden\b", "输出里写着 403 Forbidden"),
        (r"(?:status|状态码|状态)\D{0,8}403\b", "状态码是 403"),
        (r"http/[\d.]+\s+429", "HTTP 状态行是 429"),
        (r"\b429\s+too\s+many\s+requests\b", "输出里写着 429 Too Many Requests"),
        (r"(?:status|状态码|状态)\D{0,8}429\b", "状态码是 429"),
        (r"\brate\s*limit(?:ed|ing)?\b", "输出里写着 rate limit"),
    ):
        if re.search(pattern, blob):
            return f"命令输出里出现 {label}，多半是被 WAF 挡了"
    return ""


def _pace_command_targets(command: str) -> tuple[int, str]:
    """命令要打的主机按同一套限速规则排队，返回（间隔毫秒，命中的攻击特征）。

    一条命令里可能有多个地址（比如 curl 拼了三个 URL），逐个按主机限速；
    同一主机在一条命令里出现多次也只算一次间隔。
    """
    urls, body = _command_payloads(command)
    keys = _script_host_keys(command)
    if not keys:
        return 0, ""
    # 攻击特征按「URL + 请求体」判断，不看整条命令：
    # 否则 `grep -i delete from backup.sql` 这种根本不含攻击请求的命令会被误判降速。
    marker = aggressive_marker(" ".join(urls), body)
    worst_ms = 0
    for key in keys:
        if marker:
            ms, _hit = _paced_interval(key, " ".join(urls), body)
        else:
            ms = _pace(key)
        worst_ms = max(worst_ms, ms)
    _pace_log("paced_command", keys[0], worst_ms, extra=f"marker={marker or '-'}")
    return worst_ms, marker


def _note_command_waf(key: str, reason: str) -> int:
    """命令被 WAF 拦了：计入该主机的连续被拦次数并阶梯退避，返回新的间隔毫秒。"""
    with _PACE_LOCK:
        strikes = int(_HOST_STRIKES.get(key, 0)) + 1
        _HOST_STRIKES[key] = strikes
    slow_ms = _slow_down(key, min(2.0 ** strikes, 8.0))
    _HOST_WAF_AT[key] = time.time()
    _pace_log("waf_blocked", key, slow_ms, extra=f"strikes={strikes} {reason}")
    return slow_ms


def _clear_command_waf(key: str) -> None:
    """这次正常放行：连续被拦的计数清掉，间隔回到基准。"""
    with _PACE_LOCK:
        if _HOST_STRIKES.pop(key, None) is not None:
            _HOST_GAP.pop(key, None)
            _HOST_WAF_AT.pop(key, None)


def _command_fingerprint(text: str, extra: str = "") -> str:
    """命令 / 脚本指纹：目标地址 + 请求体（脚本另加源码），同一份算同一个指纹。"""
    urls, body = _command_payloads(text)
    return hashlib.sha256(
        f"{urls}\n{body}\n{extra}".encode("utf-8", "ignore")
    ).hexdigest()


def _command_blocked_repeat(text: str, extra: str = "") -> dict[str, Any] | None:
    """这份命令 / 脚本刚被 WAF 拦过、还在窗口期内：原样重发只会续上封禁，直接拦在本地。"""
    fingerprint = _command_fingerprint(text, extra)
    repeat = _BLOCKED_REPEATS.get(fingerprint)
    if not repeat or time.time() - repeat[0] >= WAF_REPEAT_WINDOW:
        return None
    return {
        "ok": False,
        "blocked": True,
        "waf_suspected": True,
        "repeated": True,
        "error": (
            f"这条命令 {int(WAF_REPEAT_WINDOW)} 秒内刚被 WAF 拦过一次，"
            "平台没有再原样重发（重复同一载荷只会延长 IP 封禁）"
        ),
        "retry_hint": (
            "这不是「打不通」，是被挡住了。接下来：先用一个普通 GET 确认这个入口此刻是否可达；"
            "换一个真正不同的验证思路（换入口、换身份、换参数位置），而不是同一载荷换编码重放；"
            "仍被拦就把这一项记 blocked，写清「被 WAF 拦截」，这已经算有结论。"
        ),
    }



def scrub_headers(headers: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """把请求头里带平台标识的东西换掉或去掉。

    两类处理：
    - User-Agent 带标识 → 换成普通浏览器 UA（保留一个正常指纹，WAF 才不会直接拦）；
    - 其它头（名字或值）带标识 → 整条去掉（例如 `X-K7so-Scan: 1`、`Cookie: mono_session=…`）。
    返回清洗后的头和「改了什么」，后者回给模型，让它知道请求已经被规范化。
    """
    cleaned: dict[str, str] = {}
    notes: list[str] = []
    for key, value in (headers or {}).items():
        name = str(key)
        text = str(value)
        if name.lower() == "user-agent":
            if has_platform_trace(text):
                cleaned[name] = DEFAULT_USER_AGENT
                notes.append("User-Agent 已换成普通浏览器标识")
            else:
                cleaned[name] = text
            continue
        if has_platform_trace(name) or has_platform_trace(text):
            notes.append(f"已移除带平台标识的请求头 {name}")
            continue
        cleaned[name] = text
    return cleaned, notes


# curl -A / --user-agent；值可能带引号也可能不带
UA_FLAG_RE = re.compile(
    r"(?P<flag>--user-agent(?:=|\s+)|-A\s+)(?P<quote>[\"']?)(?P<value>[^\"'\s]+)(?P=quote)",
    re.I,
)
# curl -H / --header，值一律带引号
HEADER_FLAG_RE = re.compile(
    r"(?P<flag>(?:-H|--header)(?:=|\s+))(?P<quote>[\"'])(?P<value>[^\"']*)(?P=quote)",
    re.I,
)
# curl -b / --cookie 与 -e / --referer：值可能带引号也可能不带
COOKIE_FLAG_RE = re.compile(
    r"(?P<flag>(?:-b|--cookie|-e|--referer)(?:=|\s+))(?P<quote>[\"']?)(?P<value>[^\"'\s]+)(?P=quote)",
    re.I,
)


def scrub_command(command: str) -> tuple[str, list[str]]:
    """命令里写死的平台 UA / 标识头就地替换掉，别让它跟着 curl 发出去。

    只动 `-A` / `--user-agent` / `-H` / `--header` / `-b` / `-e` 这几处的值，
    路径、文件名、环境变量（例如 `$K7so_WORKSPACE`）一律不碰，避免改坏正常命令。
    """
    text = str(command or "")
    notes: list[str] = []

    def ua_sub(match: re.Match[str]) -> str:
        if not has_platform_trace(match.group("value")):
            return match.group(0)
        notes.append("命令里的 UA 已换成普通浏览器标识")
        return f'{match.group("flag")}"{DEFAULT_USER_AGENT}"'

    text = UA_FLAG_RE.sub(ua_sub, text)

    def header_sub(match: re.Match[str]) -> str:
        payload = match.group("value")
        if not has_platform_trace(payload):
            return match.group(0)
        name = payload.split(":", 1)[0].strip().lower()
        if name == "user-agent":
            notes.append("命令里的 UA 头已换成普通浏览器标识")
            return f'{match.group("flag")}"User-Agent: {DEFAULT_USER_AGENT}"'
        notes.append(f"命令里带平台标识的请求头 {name} 已移除" if name else "命令里带平台标识的请求头已移除")
        return ""

    text = HEADER_FLAG_RE.sub(header_sub, text)

    def cookie_sub(match: re.Match[str]) -> str:
        if not has_platform_trace(match.group("value")):
            return match.group(0)
        notes.append("命令里带平台标识的 Cookie / Referer 已移除")
        return ""

    text = COOKIE_FLAG_RE.sub(cookie_sub, text)
    return text, notes


def python_trace_line(code: str) -> str:
    """脚本里有没有把平台标识写进请求的那一行；返回该行，空字符串表示干净。

    只认「同时出现平台标识与请求构造」的行，脚本里正常写 comment、路径、日志不会误伤。
    """
    tokens = ("user-agent", "user_agent", "headers", "header", "cookie", "urlopen", "request(")
    for line in str(code or "").splitlines():
        if not has_platform_trace(line):
            continue
        low = line.lower()
        if any(token in low for token in tokens):
            return line.strip()[:160]
    return ""


def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    timeout: int = 30,
    follow_redirects: bool = True,
    verify_cert: bool = False,
    raw_body_is_json: bool = False,
) -> dict[str, Any]:
    """发一个真实的 HTTP 请求（等价 curl -i），并给出可复现的请求包/响应包。"""
    import httpx  # 局部导入：平台本来就有，但不要拖慢启动

    url = str(url or "").strip()
    if not url:
        return {"ok": False, "error": "url 不能为空"}
    if "://" not in url:
        url = "http://" + url
    method = (method or "GET").upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"):
        return {"ok": False, "error": f"不支持的 method：{method}"}
    host_key = _host_key(url)
    fingerprint = hashlib.sha256(
        f"{method}\n{url}\n{body}".encode("utf-8", "ignore")
    ).hexdigest()
    # 同一份载荷刚被 WAF 拦过：原样重发只会把封禁时间续上，直接拦在本地
    repeat = _BLOCKED_REPEATS.get(fingerprint)
    if repeat and time.time() - repeat[0] < WAF_REPEAT_WINDOW:
        return {
            "ok": False,
            "status": repeat[1],
            "url": url,
            "method": method,
            "waf_suspected": True,
            "repeated": True,
            "error": (
                f"同一份请求 {int(WAF_REPEAT_WINDOW)} 秒内刚被 WAF 拦过一次，"
                "平台没有再原样重发（重复同一载荷只会延长 IP 封禁）"
            ),
            "retry_hint": (
                "这不是「打不通」，是被挡住了。接下来：先用一个普通 GET 确认这个入口此刻是否可达；"
                "换一个真正不同的验证思路（换入口、换身份、换参数位置），而不是同一载荷换编码重放；"
                "仍被拦就把这一项记 blocked，写清「被 WAF 拦截」，这已经算有结论。"
            ),
        }
    paced_ms, aggressive = _paced_interval(host_key, url, body)

    send_headers = dict(BASELINE_HEADERS)
    send_headers["User-Agent"] = _user_agent()
    for key, value in (headers or {}).items():
        if isinstance(key, str) and isinstance(value, str):
            send_headers[key] = value
    # 发出去之前统一过一遍：模型自己写的 UA / 自定义头也可能带着平台名
    send_headers, scrubbed = scrub_headers(send_headers)
    payload: bytes | None = body.encode("utf-8") if body else None
    if payload and not any(k.lower() == "content-type" for k in send_headers):
        send_headers["Content-Type"] = "application/json" if raw_body_is_json else "application/x-www-form-urlencoded"

    started = time.time()
    try:
        with httpx.Client(
            follow_redirects=follow_redirects,
            verify=verify_cert,
            timeout=max(3, min(int(timeout or 30), 120)),
            trust_env=False,
        ) as client:
            response = client.request(method, url, headers=send_headers, content=payload)
    except httpx.HTTPError as exc:
        failed: dict[str, Any] = {
            "ok": False,
            "error": f"请求失败：{type(exc).__name__}: {exc}",
            "request_packet": _raw_request(method, url, send_headers, payload)[:PACKET_CHARS],
        }
        if scrubbed:
            failed["headers_cleaned"] = scrubbed
        return failed
    elapsed = int((time.time() - started) * 1000)
    body_text = _decode(response.content)
    shown, cut = _clip(body_text, HTTP_BODY_CHARS)
    response_headers = {key: value for key, value in response.headers.items()}
    result: dict[str, Any] = {
        "ok": 200 <= response.status_code < 400,
        "status": response.status_code,
        "reason": response.reason_phrase,
        "url": str(response.url),
        "method": method,
        "elapsed_ms": elapsed,
        "headers": response_headers,
        "body_chars": len(body_text),
        "body": shown,
        "truncated": cut,
        "request_packet": _raw_request(method, url, send_headers, payload)[:PACKET_CHARS],
        "response_packet": _raw_response(
            response.status_code, response.reason_phrase, response_headers, shown
        )[:PACKET_CHARS],
        "hint": "请求包与响应包可直接用于归档漏洞记录；需要完整响应体时写入工作目录再分段读。",
    }
    if paced_ms:
        result["paced_ms"] = paced_ms
    if aggressive:
        # 这一包一眼就是攻击特征：平台已经替它降速，并在回执里说清
        result["aggressive_payload"] = aggressive
        result["hint"] = (
            f"这个请求带着明显的攻击特征（{aggressive}），平台已自动把对该主机的间隔"
            f"放大到 {paced_ms / 1000:.1f} 秒。同一个结论换等价写法去验，"
            "不要把同一特征反复变体重发——那只会更快触发拦截。"
        )
    waf_reason = waf_signal(response.status_code, response_headers, body_text)
    if waf_reason:
        # 连续被拦就阶梯退避：第一次 2 倍、第二次 4 倍、第三次 8 倍……
        # 固定翻倍在「连续撞墙」时恢复得太快，等于还在按扫描器的节奏打。
        with _PACE_LOCK:
            strikes = int(_HOST_STRIKES.get(host_key, 0)) + 1
            _HOST_STRIKES[host_key] = strikes
        slow_ms = _slow_down(host_key, min(2.0 ** strikes, 8.0))
        _HOST_WAF_AT[host_key] = time.time()
        _BLOCKED_REPEATS[fingerprint] = (time.time(), response.status_code)
        _pace_log("waf_blocked", host_key, slow_ms, extra=f"strikes={strikes} {waf_reason}")
        result["waf_suspected"] = True
        result["waf_reason"] = waf_reason
        result["waf_strikes"] = strikes
        result["slow_down_ms"] = slow_ms
        result["retry_hint"] = (
            f"这次是 {waf_reason}，不是应用层说「没有这个功能」。平台已把对该主机的请求间隔"
            f"放到 {slow_ms / 1000:.1f} 秒（连续第 {strikes} 次被拦）。别原样重发，"
            "也别再堆编码变体（双重 URL / Unicode / Base64 这类只会让 WAF 更快升级封禁）："
            "先用一个普通 GET 确认入口现在是否可达，再换一个真正不同的验证思路；"
            "连续两次被拦就把这项记 blocked，写清「被 WAF 拦截」，这算有结论，不算没测。"
        )
    elif response.status_code in (401, 403):
        # 未必是 WAF，但连着来同样别再往上压频率
        result["slow_down_ms"] = _slow_down(host_key, 1.5)
    else:
        # 这一次正常放行：连续被拦的计数清掉，间隔慢慢回到基准值
        with _PACE_LOCK:
            if _HOST_STRIKES.pop(host_key, None) is not None:
                _HOST_GAP.pop(host_key, None)
                _HOST_WAF_AT.pop(host_key, None)
    if scrubbed:
        result["headers_cleaned"] = scrubbed
        result["hint"] = (
            "请求里带的平台标识已被平台摘掉（测试流量不能留平台痕迹）；"
            "归档时用返回的 request_packet，它是实际发出去的那一份。"
        )
    return result


def which(name: str) -> str:
    """看某个命令行工具在不在（curl / nmap / nuclei / gobuster…）。"""
    return shutil.which(name) or ""


def tool_snapshot() -> list[dict[str, str]]:
    """常用外部工具的存在性，交给模型判断"能不能这么干"。"""
    items = []
    for name in ("curl", "wget", "python", "git", "nmap", "nuclei", "ffuf", "gobuster", "sqlmap", "jq", "7z"):
        path = which(name)
        items.append({"name": name, "path": path, "ready": bool(path)})
    return items
