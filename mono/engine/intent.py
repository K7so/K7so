"""先把用户这句话读懂，再决定怎么干。

平台原先只分「提问」和「派活」两类：句子里只要带「漏洞」「测试」，就按「整体渗透」
处理——哪怕用户点名只要某一个接口的漏洞链，也会被推去把能力清单几十项逐项过一遍，
一轮接一轮地「接着做没做过的」。用户看到的就是「不听我说什么，自己埋头跑死流程」。

这里把「派活」再拆一层：

- ``sweep``  把目标整体过一遍（「把这个站测了」「全面评估」「全部测完」）
             → 能力清单才是交付条件，按台账推进
- ``focus``  点名要某一样东西（「给我 X 接口的完整漏洞链」「这条漏洞怎么复现」）
             → 只围着它做，把那件东西交付出来就算完，不拿清单卡人

判不准就按 sweep 走：宁可多测，也不要把用户交办的事漏做。判断只看用户的原话，
不看模型怎么措辞——这是「读懂指令」这件事在平台侧唯一能自证的地方。
"""
from __future__ import annotations

import re
from typing import Any

from ..db import db

# 要「一条链」而不是一句判断：收尾时必须给步骤与报文
CHAIN_WORDS: tuple[str, ...] = (
    "漏洞链", "利用链", "攻击链", "完整链路", "调用链", "利用过程", "利用方式",
    "复现步骤", "复现", "怎么打", "怎么打通", "如何利用", "怎么利用", "怎么绕过", "打通",
)

# 点名某一种安全问题：说到它，就是在要「这一类的结果」，不该再按清单铺开
SECURITY_OBJECTS: tuple[str, ...] = (
    "越权", "注入", "未授权", "任意文件", "任意用户", "任意", "绕过", "上传",
    "文件读取", "命令执行", "代码执行", "接管", "遍历", "ssrf", "弱口令", "xss",
    "csrf", "伪造", "鉴权", "权限", "敏感信息", "信息泄露", "目录索引",
)

# 是非问句：单独出现不算交付物（「首页能不能打开」不是要安全结论），
# 只有和上面某一种安全问题连在一起（「这个参数能不能注入」）才算点名
YESNO_WORDS: tuple[str, ...] = (
    "能不能", "可不可以", "是否可以", "能否", "有没有", "是否", "行不行",
)

# 铺开：出现这些词就是在要「整体一遍」，哪怕句子里点了某个对象
SWEEP_WORDS: tuple[str, ...] = (
    "全站", "整个站", "整站", "整个系统", "整个平台", "整体", "全面", "全量",
    "全部测", "都测", "全测", "全补", "所有接口", "所有模块", "每个接口",
    "每一个接口", "过一遍", "扫一遍", "跑一遍", "测一遍", "系统测", "全面测试", "完整测试",
)

# 「测一下这站的安全性」「重点看数据泄露和实际危害」：说的是整体，不是某一件
BROAD_HINTS: tuple[str, ...] = (
    "安全性", "安全评估", "评估", "重点看", "体检", "风险面", "攻击面",
)

# 用户明确只要一段文字、不让动手（「不要调用任何工具，只输出…」「只回答一句」）：
# 这是问答，不是派活。以前句子里碰巧带「测试 / 安全」两个字就被判成整体评估，
# 一句话提问也会被推去把能力清单逐项跑一遍。
CHAT_ONLY_RE = re.compile(
    r"(?:不要|不用|别|无需|禁止|不许)\s*(?:再)?\s*(?:调用|使用|动用|跑|执行)?\s*(?:任何)?\s*"
    r"(?:工具|命令|脚本|扫描|测试|动手)"
    r"|只\s*(?:输出|回答|回复|打印|列出|说一句|写一段)"
)

# 明确是在把偏好 / 经验写回记忆（「记住这条偏好」「写回记忆文件」「用 write_memory 追加」）：
# 这是记笔记，不是渗透任务。句子里常带「测试报告要包含复现步骤」这类字眼，
# 不单独认出来就会被判成整体测试，平台按台账自动继续、把模型拖去扫目标。
MEMORY_SAVE_RE = re.compile(
    r"write_memory|写回记忆|写入记忆|记到记忆|存到记忆|保存到记忆"
    r"|(?:记忆文件|记忆目录|memory\.md)[^。；\n]{0,24}(?:追加|写入|记下|保存|更新|记一条)"
    r"|(?:追加|写入|记下|保存|更新)[^。；\n]{0,24}(?:记忆文件|记忆目录|memory\.md)"
    r"|记住[^。；\n]{0,12}(?:偏好|约定|习惯|结论|经验|规则)"
)

# 「测试 X 有没有漏洞」这类是非问句问的是整体：它要的是「这站安不安全」，
# 不是某一条链。以前把「有没有」当交付物，结果整站评估被办成了找一条判断。
GENERAL_VULN_RE = re.compile(
    r"(?:有没有|有无|是否存在|存在哪些|有哪些|有什么|哪些)\s*[^，。；！？\n]{0,8}?"
    r"(?:漏洞|问题|风险|弱点|安全隐患)"
    r"|(?:漏洞|风险|安全问题)\s*(?:多不多|多吗|严重吗|有没有)"
)

URL_RE = re.compile(r"https?://[^\s\"'<>，。；、）)】]+", re.IGNORECASE)
# 接口路径：至少两段，允许带查询串；用来认「/web/orders/findFileUrl」这种点名
PATH_RE = re.compile(r"/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-]+)+(?:\?[^\s\"'<>，。；、）)】]*)?")
DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,12}(?::\d{2,5})?"
)
# 「这个接口」「这条漏洞」「刚才那个地址」：没写具体地址，但指向明确
REFER_RE = re.compile(
    r"(?:这个|那个|该|这条|那条|刚才那个|上面那个|前面那个|同一条)\s*"
    r"(?:接口|漏洞|地址|页面|参数|路径|点|链|URL|url)"
)

_FILE_TAIL = {
    "md", "txt", "json", "py", "js", "ts", "png", "jpg", "jpeg", "gif", "log", "csv",
    "html", "htm", "pdf", "docx", "xlsx", "pptx", "zip", "gz", "tar", "sh", "bat",
    "exe", "jar", "conf", "yaml", "yml", "xml", "sql", "bak", "db", "ini", "toml",
}


def _trim(text: str, limit: int = 120) -> str:
    value = str(text or "").strip()
    return value if len(value) <= limit else value[: limit - 1] + "…"


def target_of(text: str) -> str:
    """句子里点名的那个对象：完整 URL > 接口路径 > 域名 > 「这个接口」这类指代。"""
    value = str(text or "")
    url = URL_RE.search(value)
    if url:
        return url.group(0).rstrip(".,;，。；、")
    path = PATH_RE.search(URL_RE.sub(" ", value))
    if path:
        return path.group(0).rstrip(".,;，。；、")
    for match in DOMAIN_RE.finditer(value):
        host = match.group(0)
        # 文件名不是域名（报告.pdf / data.json）
        if host.rsplit(":", 1)[0].rsplit(".", 1)[-1].lower() in _FILE_TAIL:
            continue
        return host
    refer = REFER_RE.search(value)
    if refer:
        return refer.group(0).replace(" ", "")
    return ""


def chain_wanted(deliverable: str) -> bool:
    """要的是「一条链」（步骤 + 报文），还是一句判断。"""
    return any(word in str(deliverable or "") for word in CHAIN_WORDS)


def deliverable_of(value: str) -> str:
    """这句话要交的到底是哪一件东西。

    三档，从具体到宽松：
    1. 要一条链（「完整漏洞链」「怎么复现」）——收尾必须有步骤与报文
    2. 点名某一种安全问题（「越权过一遍」「能不能注入」）——交的是那一类的结论
    3. 只是是非问句（「首页能不能打开」）——不算交付物，别当成安全结论去判收尾
    """
    for word in CHAIN_WORDS:
        if word in value:
            return word
    obj = next((word for word in SECURITY_OBJECTS if word in value.lower()), "")
    if not obj:
        return ""
    yesno = next((word for word in YESNO_WORDS if word in value), "")
    return f"{yesno}{obj}" if yesno else obj


def classify(text: str) -> dict[str, Any]:
    """这句话要什么：``focus`` 点名一件东西 / ``sweep`` 整体一遍 / ``chat`` 其它。"""
    value = str(text or "").strip()
    info: dict[str, Any] = {
        "kind": "chat",
        "target": "",
        "deliverable": "",
        "text": _trim(value, 400),
        "reason": "",
        "chat_only": False,
    }
    if not value:
        return info
    lowered = value.lower()
    # 明确说了「不要调用任何工具 / 只输出文字」：这是问答，不是派活
    if CHAT_ONLY_RE.search(value):
        info["reason"] = "用户只要文字答复、明确不让调用工具"
        info["chat_only"] = True
        return info
    # 明确是在把偏好 / 经验写回记忆：这是记笔记，不按渗透任务推进（除非句子里还点了目标或要整体测）
    if MEMORY_SAVE_RE.search(value) and not target_of(value) and not any(
        word in value for word in SWEEP_WORDS
    ):
        info["reason"] = "用户要求把偏好/经验写回记忆，不是渗透任务"
        info["chat_only"] = True
        return info
    deliverable = deliverable_of(value)
    sweep = [word for word in SWEEP_WORDS if word in value]
    target = target_of(value)
    general = bool(GENERAL_VULN_RE.search(value))
    broad = any(word in value for word in BROAD_HINTS) and not any(
        word in value for word in CHAIN_WORDS
    )
    # 「越权」这类点名比「过一遍」这种说法更具体：说了测哪种，就按定向办
    specific = bool(deliverable) and (
        chain_wanted(deliverable)
        or any(obj in deliverable.lower() for obj in SECURITY_OBJECTS)
    )
    # 要一条链，或者点名一种安全问题，且点了对象：这是定向交付
    if specific and target and not general and not broad:
        info.update(
            kind="focus",
            target=target,
            deliverable=deliverable,
            reason=f"点名要「{_trim(target, 60)}」的「{deliverable}」",
        )
    elif sweep:
        info.update(kind="sweep", target=target, reason=f"要整体过一遍（{'、'.join(sweep[:2])}）")
    elif general or any(
        word in lowered for word in ("测试", "渗透", "漏洞", "评估", "安全", "攻击面", "测一下", "测测")
    ):
        info.update(kind="sweep", target=target, reason="交办的是整体测试")
    return info


def card_text(info: dict[str, Any]) -> str:
    """开工前给用户看的一句「我按你说的做」，证明这句话被读懂了。"""
    kind = str(info.get("kind") or "")
    target = str(info.get("target") or "")
    if kind == "focus":
        head = f"按你说的做：{_trim(target, 46)}"
        tail = f"交付「{info.get('deliverable')}」，只围着这条链走"
        return f"{head} · {tail}" if target else f"按你说的做：交付「{info.get('deliverable')}」"
    if kind == "sweep":
        head = f"按你说的做：{_trim(target, 46)} 整体过一遍" if target else "按你说的做：整体过一遍"
        return f"{head}，按能力清单推进"
    return ""


def task_block(info: dict[str, Any]) -> str:
    """塞给模型的「这一轮到底办哪件事」：原话 + 平台判定的做法 + 这一类的规矩。"""
    kind = str(info.get("kind") or "")
    if kind == "focus":
        target = str(info.get("target") or "用户点名的那个对象")
        deliverable = str(info.get("deliverable") or "结论")
        chain = chain_wanted(deliverable)
        rules = [
            f"1. 只围着这一个对象走：它的入口、参数、鉴权、数据归属，一步一步往下，"
            f"直到把「{deliverable}」交出来。"
            + ("每一步都要有请求包与响应包，收尾按规则 27 写。" if chain else ""),
            "2. 不要为了凑能力清单去测不相关的接口——这一轮台账不是交付条件，也不会因此把你推回去。",
            "3. 这条链上确实需要下一跳（比如要拿这个接口吐出来的 ID 去打另一个接口）才扩到那个接口，"
            "并在正文里说清为什么扩。",
            "4. 走不到底就交付「走到哪一步、卡在哪、为什么」，同样算交付完；不要用一句「无法利用」带过。",
        ]
        mode = f"定向交付：只要「{_trim(target, 80)}」的{deliverable}，不做整体评估。"
    else:
        rules = [
            "1. 按能力权重从高到低推进，每验完一项就 report_capability 报结论。",
            "2. 台账没满就不算交付；平台会按台账把你推回去继续补，这是这一类的正常节奏。",
        ]
        target = str(info.get("target") or "")
        mode = (
            f"整体测试：把「{_trim(target, 80)}」整体过一遍，按能力清单推进。"
            if target
            else "整体测试：按能力清单把用户交办的目标过一遍。"
        )
    return (
        "【平台已经读懂这句话，这一轮按它办，不用你自己猜要做什么】\n"
        f"用户原话：{info.get('text')}\n"
        f"平台判定的做法：{mode}\n"
        "这一类的规矩：\n" + "\n".join(rules)
    )


def delivered(conclusion: str, deliverable: str) -> bool:
    """这一轮算不算把点名要的东西交出来了。"""
    body = str(conclusion or "")
    if chain_wanted(deliverable):
        has_steps = ("步骤" in body) or bool(re.search(r"^\s*[1１][.、）)]", body, re.MULTILINE))
        has_packet = ("请求包" in body) or ("```http" in body)
        return has_steps and has_packet
    # 一句判断 + 支撑它的报文物证，就是交付。这里不再另设字数门槛：
    # 一条越权本来可以三句话讲完，按字数卡人只会把「已经答完」的再推回去重做一遍。
    text = body.strip()
    if len(text) < 30:
        return False
    if re.search(r"```http|请求包|响应包|HTTP/1\.1", text):
        return True
    return len(text) >= 240 and any(
        word in text for word in ("存在", "不存在", "可以", "不能", "能", "没有", "有", "结论")
    )


FOCUS_PUSH = (
    "【平台提示：这一轮要交的那件东西还没成形】\n"
    "用户点名要的是「{target}」的「{deliverable}」。\n"
    "现在这份正文里还看不到完整的东西——{missing}。\n"
    "接着做，但只围着这一条：补到能让人照着走一遍为止；走不通就把「卡在哪一步、为什么」写清，"
    "那也算交付。不要去测清单里的其它项。"
)


def missing_bits(conclusion: str, deliverable: str) -> str:
    """还缺什么：直接用一句话点出来，别让模型自己猜。"""
    body = str(conclusion or "")
    if chain_wanted(deliverable):
        bits: list[str] = []
        if "步骤" not in body and not re.search(r"^\s*[1１][.、）)]", body, re.MULTILINE):
            bits.append("缺一步一步的复现过程")
        if "请求包" not in body and "```http" not in body:
            bits.append("缺每一步自己的请求包与响应包")
        if not bits:
            bits.append("链路没走到底，也没说清为什么走不通")
        return "，".join(bits)
    return "结论没落到「是 / 不是」上，也没有支撑它的那次请求"


def focus_continue(info: dict[str, Any]) -> str:
    """自动继续时给定向任务的下一轮：还是围着同一件东西，不拐去清单。"""
    target = str(info.get("target") or "用户点名的那个对象")
    deliverable = str(info.get("deliverable") or "结论")
    return (
        "【自动继续 · 还是这一件】\n"
        f"用户点名要的是「{_trim(target, 80)}」的「{deliverable}」，这个交办没有变。\n"
        "上一轮做到哪就接着往下，缺什么补什么：链路缺哪一步就补哪一步，报文缺哪个就重发拿回来。\n"
        "不要转去测能力清单里的其它项——这一轮不是整体测试，清单不参与交付判定。\n"
        "红线不变：只做只读验证，不写改删数据、不压测、不爆破、不横向。"
    )


def session_task_text(session_id: int, limit: int = 8) -> str:
    """这一栏真正的「用户交办」：最近一条能被认成 focus / sweep 的原话。

    自动继续发出去的那句（level=auto）是平台代发的，不算交办；用户后来说的
    「继续」「再挖挖」也不该把原来的交办冲掉——否则下一轮又会拐回清单。
    """
    with db() as conn:
        rows = conn.execute(
            """SELECT content FROM chat_messages
               WHERE session_id=? AND role='user' AND COALESCE(level,'')!='auto'
               ORDER BY id DESC LIMIT ?""",
            (int(session_id), int(limit)),
        ).fetchall()
    latest = ""
    for row in rows:
        text = str(row["content"] or "").strip()
        if not text:
            continue
        if not latest:
            latest = text
        if classify(text)["kind"] in ("focus", "sweep"):
            return text
    return latest
