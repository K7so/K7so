"""A 摸到的东西要当场交给 B：token、key、硬编码、账号、id、内部地址。

两个模型各跑各的，但真正的渗透往往卡在「对方手里那一步」。A 在响应体里翻到一个
token、一段硬编码的 AK/SK、一个能登录的账号、一个自增 id、一个内网地址，这些都是
B 可以直接拿去往下打的「情报」，等下一轮再顺带提一句就晚了。

这里只做一件事：从工具返回的原文里把这类东西认出来，切成一条条可以原样转交的情报。
认的时候要克制——只收「能被对方直接使用」的值，占位符、示例值、被脱敏的星号一律跳过，
否则协同记录会被一堆 `apiKey: "your-key-here"` 淹没。

真正的转交动作在 pairs/agent 那两层：入协同记录（带 `[情报]` 前缀、去重）、
以及塞进对方正在跑的那一轮（实时）。收的一端要按三个问题自检，见 pairs.notes_block。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

# 一条情报最多带多长的值：再长就是整段响应体，转交时让对方自己去取文件
MAX_VALUE = 220

# 明显不是真值的占位符：出现这些词说明是文档示例
PLACEHOLDER = (
    "your", "example", "sample", "xxxx", "***", "changeme", "change_me", "todo",
    "placeholder", "dummy", "test_key", "testkey", "null", "none", "undefined",
    "{{", "}}", "<", ">", "$(", "${",
)

_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b")
_SK = re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")
_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{12,}=*)")
_CONN = re.compile(
    r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s\"'<>]{6,}",
    re.IGNORECASE,
)
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})(?::\d{2,5})?\b"
)
# key=value / key: value / "key":"value"（JSON、JS 对象、.env、配置文件都覆盖）
# 键名后允许一个收尾引号，否则 "apiKey":"sk-..." 这种 JSON 写法认不出来
_ASSIGN = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_\-]{1,40})[\"']?\s*(?::=|=>|[:=])\s*"
    r"(?P<quote>[\"']?)(?P<value>[^\s\"',;<>{}]{6,220})(?P=quote)"
)
_SECRET_NAME = re.compile(
    r"(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|app[_-]?secret|client[_-]?secret"
    r"|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|jwt|session[_-]?id"
    r"|password|passwd|pwd|pass|私钥|密钥|令牌|口令|密码)",
    re.IGNORECASE,
)
_COOKIE = re.compile(r"\b(?:PHPSESSID|JSESSIONID|SESSION|sid|token|auth)\s*=\s*([A-Za-z0-9%\-._]{10,})")
# 名字后面允许跟一个收尾引号：JSON / JS 对象里是 "username":"admin" 这种写法，
# 不认这个引号就等于把最常见的配置泄露源整个漏掉
_NAME_END = r"[\"']?\s*[:：=]\s*[\"']?"
_ACCOUNT = re.compile(
    r"(?:账号|用户名|用户|username|user|account|login)" + _NAME_END + r"([A-Za-z0-9._@\-]{2,48})",
    re.IGNORECASE,
)
_PASSWORD = re.compile(
    r"(?:密码|口令|password|passwd|pwd|pass)" + _NAME_END + r"([^\s\"',;<>]{3,64})",
    re.IGNORECASE,
)
# 自增 id 这类弱标识：只在响应体里显式出现「id 字段 = 数字」时才收，且要连着接口路径一起去
_ID_FIELD = re.compile(r"[\"'](?:id|uid|userId|orderId|accountId|pid|aid)[\"']\s*:\s*(\d{2,12})")


def _clean(value: str) -> str:
    return str(value or "").strip().strip("\"'`").rstrip(".,;、）)】")


def _noise(value: str) -> bool:
    low = value.lower()
    if len(value) < 4:
        return True
    if set(value) <= {"*", "x", "X", ".", "-", "0"}:
        return True
    return any(word in low for word in PLACEHOLDER)


def _add(found: dict[str, str], kind: str, value: str, name: str = "") -> None:
    value = _clean(value)[:MAX_VALUE]
    if not value or _noise(value):
        return
    # 同一个值只报一次：`sk-xxx` 既会被认成「API Key」，也会被认成「硬编码凭据（apiKey）」，
    # 两条一起转过去等于让对方看两遍同一个 key
    if value in {item["value"] for item in found["items"]}:
        return
    label = kind if not name else f"{kind}（{name}）"
    found["items"].append({"kind": label, "value": value})


def scan(text: str, limit: int = 8) -> list[dict[str, str]]:
    """从一段原文里挑出可以直接转交的高价值信息。

    返回 ``[{"kind": "API Key", "value": "..."}]``，最多 ``limit`` 条；
    同一条只出现一次，认不出的宁可不报。

    挑选顺序按「对方能多快用上」排：能登录的账号最先，凭据次之，内网地址 / 自增 id 最后。
    截到上限时先丢掉的是弱线索，而不是账号。
    """
    body = str(text or "")
    found: dict[str, Any] = {"items": []}
    if not body.strip():
        return []
    # 账号 + 口令要挨在一起才算「能登录的账号」：单独一个用户名或一句报错里的
    # password 字段拼不出可用凭据，硬拼只会给对方一条假线索
    accounts = list(_ACCOUNT.finditer(body))
    passwords = list(_PASSWORD.finditer(body))
    for account in accounts:
        for password in passwords:
            if abs(password.start() - account.start()) > 900:
                continue
            user = _clean(account.group(1))
            secret = _clean(password.group(1))
            if _noise(user) or _noise(secret):
                continue
            if user.lower() in ("password", "passwd", "pass", "pwd", "账号", "用户名"):
                continue
            _add(found, "可登录账号", f"{user} / {secret}")
            break
    for match in _JWT.finditer(body):
        _add(found, "JWT", match.group(0))
    for match in _AWS.finditer(body):
        _add(found, "云访问密钥", match.group(0))
    for match in _SK.finditer(body):
        _add(found, "API Key", match.group(0))
    for match in _BEARER.finditer(body):
        _add(found, "Bearer Token", match.group(1))
    for match in _ASSIGN.finditer(body):
        name = match.group("name")
        if _SECRET_NAME.search(name):
            _add(found, "硬编码凭据", match.group("value"), name)
    for match in _COOKIE.finditer(body):
        _add(found, "会话 Cookie", match.group(1))
    for match in _CONN.finditer(body):
        _add(found, "数据库连接串", match.group(0))
    for match in _PRIVATE_IP.finditer(body):
        _add(found, "内网地址", match.group(0))
    if len(found["items"]) < limit:
        ids = [m.group(1) for m in _ID_FIELD.finditer(body)]
        if ids:
            _add(found, "自增 ID", ids[0])
    return found["items"][:limit]


def digest(kind: str, value: str) -> str:
    """同一条情报只转交一次：按值算指纹，换了个 kind 也算同一条。"""
    raw = f"{_clean(value)}".lower()
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()


def message(items: list[dict[str, str]], source: str = "") -> str:
    """拼成一条协同消息：对方要能一眼看到「这是什么、值是什么、在哪拿到的」。"""
    if not items:
        return ""
    parts = [f"{item['kind']}={item['value']}" for item in items]
    text = "[情报] " + "；".join(parts)
    if source:
        text += f" · 出处：{_clean(source)[:160]}"
    return text


def has_intel(text: str) -> bool:
    return bool(scan(text, limit=1))
