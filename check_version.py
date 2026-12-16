"""一行确认手里这份源码是不是当前版本。

    python check_version.py

只用标准库，不装依赖、不启动服务也能跑。它做四件事：
1) 读出 mono/config.py 里的 APP_VERSION；
2) 按 mono/main.py 同样的算法（四个静态文件内容 md5 取前 10 位）现算构建号；
3) 检查关键标记是否都在、旧版残留是否已清掉；
4) 给出结论：这份源码是不是 v3.7.40。
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "mono" / "static"
FILES = ("app.js", "duo.js", "style.css", "index.html")
# 打包时的构建号；源码又改过就会不一致，这时候以现算的为准
EXPECTED_VERSION = "3.7.40"
EXPECTED_BUILD = "e1a6db3c7d"

MARKS = [
    ("重大发现卡的级别模板", "mono/static/app.js", "const FINDING_CARD_SUB = {"),
    ("卡片副行的类名", "mono/static/app.js", 'class="chat-finding-sub"'),
    ("卡片标题样式", "mono/static/style.css", ".chat-msg.progress.highlight .chat-finding-head {"),
    ("台账推回硬上限", "mono/engine/agent.py", "MAX_LEDGER_PUSHES = 80"),
    ("攻击特征识别", "mono/engine/shell.py", "def aggressive_marker("),
    ("WAF 连续被拦计数", "mono/engine/shell.py", "_HOST_STRIKES"),
    ("限速跨线程加锁", "mono/engine/shell.py", "_PACE_LOCK = threading.Lock()"),
    ("敏感路径放大间隔", "mono/engine/checks.py", "SENSITIVE_PATH_FACTOR = 4.0"),
    ("思考中文案过期回落", "mono/static/duo.js", "DUO_TYPING_STALE_MS"),
    ("下发后的宽限期", "mono/static/duo.js", "DUO_RUN_GRACE_MS"),
    ("没勾的能力不测", "mono/engine/capabilities.py", "明确关掉"),
    ("轮询不掐断正在跑的流", "mono/static/duo.js", "key === DUO.tab && !lane.ctrl) duoAttach(key)"),
    ("预算取值有兜底", "mono/api/chat.py", "def _budget_of("),
    ("模型设置弹窗有入口", "mono/static/duo.js", "duo-${key}-more"),
    ("完整设置按钮在页面上", "mono/static/index.html", 'id="duo-a-more"'),
    ("命令出口也限速", "mono/engine/shell.py", "def _pace_command_targets("),
    ("命令里的目标主机提取", "mono/engine/shell.py", "def _script_host_keys("),
    ("命令输出里的 WAF 拦截识别", "mono/engine/shell.py", "def _script_waf_hit("),
    ("命令重复拦截", "mono/engine/shell.py", "def _command_blocked_repeat("),
    ("编码载荷也认攻击特征", "mono/engine/shell.py", "def _percent_decode("),
    ("不主动触发 WAF", "mono/engine/agent.py", "不主动触发目标的防护机制"),
    ("只做存在性检测", "mono/engine/agent.py", "验证用最小无害载荷"),
    ("两栏逐条消息指纹", "mono/static/duo.js", "function duoMessageSigs("),
    ("两栏指纹差异比对", "mono/static/duo.js", "function duoDiffSigs("),
    ("两栏那行字单独更新", "mono/static/duo.js", "function duoRefreshTyping("),
    ("单栏逐条消息指纹", "mono/static/app.js", "function chatMessageSigs("),
    ("单栏指纹差异比对", "mono/static/app.js", "function chatDiffSigs("),
    ("单栏那行字单独更新", "mono/static/app.js", "function chatRefreshTyping()"),
    ("那行字基文案单独包一层", "mono/static/app.js", 'class="typing-base"'),
    ("流式增量会报告成败", "mono/static/duo.js", "if (!bubble) return false;"),
    ("SSE 收尾先吐完积压事件", "mono/api/chat.py", "queue.get_nowait()"),
    ("台账没测完不刹车", "mono/api/chat.py", "if repeat_rounds >= 2 and not ledger_open:"),
    ("台账未满时平台代拍板", "mono/engine/agent.py", "autonomy_granted(session_id) or _pending_left() > 0"),
    ("思考秒数文案", "mono/static/app.js", "· 思考${sec}s"),
    ("429 限流识别", "mono/engine/agent.py", "def _rate_limit_error("),
    ("限流退避等待", "mono/engine/agent.py", "RATE_LIMIT_RETRY_WAIT = max("),
    ("自动继续按限流长等", "mono/api/chat.py", "RATE_LIMIT_RETRY_WAIT if _rate_limit_error(failed_text)"),
    ("json.dump 不误判敏感文件", "mono/engine/agent.py", 'item.lstrip("([{").rstrip(")]}")'),
    ("缺库替代写法提示", "mono/engine/agent.py", "def script_import_hint("),
    ("工具描述如实说明缺 requests", "mono/engine/agent.py", "没有 requests/bs4/lxml"),
    ("校验报错翻成中文", "mono/main.py", "def explain_validation_error("),
    ("校验报错处理器已注册", "mono/main.py", "app.add_exception_handler(RequestValidationError, on_validation_error)"),
    ("宽松整数解析", "mono/api/lenient.py", "def soft_int("),
    ("记忆编号宽松入参", "mono/api/chat.py", "def _memory_as_int("),
    ("自动继续带出最近报错", "mono/api/chat.py", "def _brief_failure("),
    ("前端编号守卫", "mono/static/app.js", "function requireId("),
    ("接口报错兜底中文化", "mono/static/app.js", "function humanizeApiError("),
    ("任务完成停轮询", "mono/static/duo.js", "function duoStopPolling("),
    ("轮询空闲自动停", "mono/static/duo.js", "DUO_POLL_IDLE_LIMIT"),
    ("双栏滚动锚定", "mono/static/duo.js", "msgBox.dataset.pinBound"),
    ("双栏记录区贴底可关", "mono/static/duo.js", "DUO.notesPinned"),
    ("漏洞页轮询空闲停", "mono/static/app.js", "function findingsWatchIdle("),
    ("离开对话页停轮询", "mono/static/app.js", 'if (page !== "chat" && typeof duoStopPolling === "function") duoStopPolling();'),
    ("问答轮识别", "mono/engine/intent.py", "CHAT_ONLY_RE"),
    ("问答轮不按台账收尾", "mono/engine/agent.py", 'chat_turn = (not asking) and bool(plan.get("chat_only")) and not resume_note'),
    ("问答轮自动继续直接收口", "mono/api/chat.py", 'if task_plan.get("chat_only"):'),
    ("渗透测试页补齐", "mono/static/index.html", 'id="page-scans"'),
    ("已结束扫描不挂流", "mono/static/app.js", 'if (["queued", "running"].includes(String(detail.status || ""))) startStream(scanId);'),
    ("记忆目录当大脑知识", "mono/engine/agent.py", "记忆目录是你自己的大脑知识库，不是外挂资料，随时拿用"),
    ("不等提醒主动取用记忆", "mono/engine/agent.py", "不要等用户提醒才去读"),
    ("深度思考自提醒规则", "mono/engine/agent.py", "34. **学会自己提醒自己深度思考"),
    ("每轮上下文提醒深度思考", "mono/engine/agent.py", "每轮动手前先提醒自己深度思考"),
    ("预载段标成大脑知识", "mono/engine/agent.py", "你的大脑知识 / 用户级记忆"),
    ("工具描述写明大脑知识", "mono/engine/agent.py", "这是你自己的大脑知识（长期记忆），任何一轮都可以随时调用"),
    ("双栏记忆空间也是大脑知识", "mono/engine/pairs.py", "记忆空间就是你自己的大脑知识"),
    ("受控记忆写入入口", "mono/engine/workspace.py", "def memory_write("),
    ("记忆写入落点校验", "mono/engine/workspace.py", "def memory_write_target("),
    ("覆盖前备份旧记忆", "mono/engine/workspace.py", "def _backup_memory("),
    ("只写文本记忆文件", "mono/engine/workspace.py", 'MEMORY_WRITE_SUFFIXES = {".md", ".markdown", ".txt"}'),
    ("记忆写入工具", "mono/engine/agent.py", "def _tool_write_memory("),
    ("记忆写入已注册", "mono/engine/agent.py", '"write_memory": _tool_write_memory,'),
    ("记忆写入受开关控制", "mono/engine/agent.py", 'if not _setting_on("memory_write", "true"):'),
    ("提示词教写回长期经验", "mono/engine/agent.py", "学到的长期经验要写回"),
    ("目录上下文写回说明", "mono/engine/agent.py", "写回方式：write_memory("),
    ("记忆写入开关设置", "mono/api/settings.py", '"memory_write", "memory_path", "work_dir"'),
    ("记忆写入默认开启", "mono/db.py", '"memory_write": "true",'),
    ("设置页记忆写入开关", "mono/static/index.html", 'id="s-memory-write"'),
    ("前端保存记忆写入开关", "mono/static/app.js", "memory_write: $(\"#s-memory-write\").checked"),
    ("双栏写明只写自己记忆空间", "mono/engine/pairs.py", "它只会落进你自己的记忆空间"),
    ("写回记忆指令不判渗透任务", "mono/engine/intent.py", "MEMORY_SAVE_RE"),
    ("写回记忆不触发自动继续", "mono/engine/intent.py", "用户要求把偏好/经验写回记忆，不是渗透任务"),
    ("单模型草稿只摆一栏", "mono/static/duo.js", 'DUO.keys = one ? ["a"] : ["a", "b"];'),
    ("单模型隐藏多余栏", "mono/static/duo.js", "boxB.classList.toggle(\"hidden\", one);"),
    ("单模型自动建组不建重复栏", "mono/static/duo.js", 'if (b && b === a && duoReadyProviders().length <= 1) b = "";'),
    ("按会话认领漏洞", "mono/engine/agent.py", "def _session_finding_rows("),
    ("全新会话不出承上", "mono/engine/agent.py", "if not done_steps and not focus:"),
    ("承上摘要按会话取漏洞", "mono/engine/agent.py", "findings = _session_finding_rows(session_id, 40)"),
    ("删会话清理附属表", "mono/api/chat.py", "def _purge_session_side_rows("),
    ("删会话清理调用", "mono/api/chat.py", "_purge_session_side_rows(conn, session_id)"),
]
GONE = [
    ("旧的「详情见左侧漏洞结果」", "mono/static/app.js", "详情见左侧"),
    ("旧的漏洞卡样式块", "mono/static/style.css", ".chat-finding.hit-critical"),
    ("旧的单模型空态文案", "mono/static/duo.js", "不会产生对话"),
    ("旧的轮询无条件挂流", "mono/static/duo.js", "if (running && key === DUO.tab) duoAttach(key)"),
    ("旧的整串指纹（含那行字）", "mono/static/duo.js", "function duoContentSig("),
    ("旧的整串指纹（含那行字）", "mono/static/app.js", "function chatContentSig("),
    ("旧的指纹槽", "mono/static/duo.js", "lane.sig"),
    ("旧的指纹槽", "mono/static/app.js", "state.chatSig"),
    ("旧的无条件双栏轮询", "mono/static/duo.js", "if (!DUO.timer) DUO.timer = setInterval(duoPollNotes, 1500);"),
]


def read(rel: str) -> str:
    try:
        return (ROOT / rel).read_text(encoding="utf-8")
    except OSError:
        return ""


def version_of() -> str:
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', read("mono/config.py"))
    return m.group(1) if m else "?"


def build_of() -> str:
    digest = hashlib.md5()
    for name in FILES:
        path = STATIC / name
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(name.encode())
    return digest.hexdigest()[:10]


def main() -> int:
    version = version_of()
    build = build_of()
    print(f"目录      {ROOT}")
    print(f"版本      {version}")
    print(f"构建号    {build}（打包时 {EXPECTED_BUILD}）")
    print()
    ok = True
    for label, rel, needle in MARKS:
        hit = needle in read(rel)
        ok = ok and hit
        print(f"{'有' if hit else '缺'}  {label}  [{rel}]")
    for label, rel, needle in GONE:
        hit = needle in read(rel)
        ok = ok and not hit
        print(f"{'仍残留' if hit else '已清掉'}  {label}  [{rel}]")
    print()
    same_version = version == EXPECTED_VERSION
    print(f"{'一致' if same_version else '不一致'}  版本号（期望 {EXPECTED_VERSION}，实际 {version}）")
    if build != EXPECTED_BUILD:
        print("说明：构建号与打包时不同，通常是源码在打包后又改过；以现算的为准即可。")
    verdict = ok and same_version
    print()
    print("结论：这份源码是新的（v3.7.40：单模型不再被派两遍 + 新会话承上不串别的会话漏洞 + 删会话清干净附属行）" if verdict
          else "结论：这份源码不是最新版，或者只解压了一部分文件")
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
