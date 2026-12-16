"""智能工作：会话管理、状态检测与流式对话接口。"""
from __future__ import annotations

import asyncio
import json
import re
import time
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from ..db import audit, db, get_settings, now_iso, set_settings
from ..engine import coverage, intent as intent_engine, memory_spaces, pairs, shared
from ..engine.agent import (
    BIG_RESULT_TOOLS,
    LARGE_RESULT_CHARS,
    agent_busy,
    agent_running,
    auto_stopped,
    cancel_agent,
    clear_auto_stop,
    clear_auto_stops,
    confirm_label,
    RATE_LIMIT_RETRY_WAIT,
    _rate_limit_error,
    current_domain,
    declare_targets,
    domains_of,
    decide_action,
    decide_choice,
    dispatch_tool,
    forget_session_findings,
    get_action,
    pending_actions,
    peer_depth,
    pending_choices,
    progress_level,
    CONFIRM_LABELS,
    mask_sensitive,
    pick_llm,
    provider_setup,
    push_interjection,
    ready_providers,
    run_agent,
    set_peer_wake_hook,
    set_tool_session,
    tool_session,
)
from .deps import get_current_user
from .lenient import soft_int

router = APIRouter(prefix="/api/chat", tags=["chat"])


class SessionIn(BaseModel):
    title: str = ""


class MessageIn(BaseModel):
    content: str = Field(min_length=1, max_length=4000)
    provider: str = ""


class DecideIn(BaseModel):
    approve: bool = True
    provider: str = ""


class AutoIn(BaseModel):
    enabled: bool = False
    text: str = ""


# SSE 心跳间隔：模型久不出字时靠它把连接活着（代理默认 60s 就断）
SSE_HEARTBEAT_SECONDS = 15
AUTO_TEXT_DEFAULT = "继续"
AUTO_TEXT_MAX = 200
# 连续这么多轮「没有实质动作」才停：用户要的是不限次数，但不能无限烧钱。
# 判据是「有没有动手」，不是「有没有归档」——探测一轮常常还没到归档那一步；
# 而且长任务里模型常常连着两三轮回一段很长的分析文字，阈值给到 6 才不会误杀。
AUTO_IDLE_LIMIT = 6
# 勾了能力但还没验完时：用户定死了「所有能力测完才能结束」，所以空转不再是收手理由，
# 只有连续这么多轮**一点动作都没有**才暂停（并明确写「任务未完成」，别让人误以为测完了）。
AUTO_IDLE_LIMIT = 6
# 勾了能力、还没验完的时候：用户定死「任务没做完就不许停」，所以空转不再有上限。
# 0 = 不收手：一轮没动作就再推一轮，把提醒加重，直到验完或用户自己按停止。
# 真正剩下的人为刹车只有三条：用户点停止、有件事等他拍板、页面断了两分钟以上（人已离开）。
AUTO_IDLE_LIMIT_WITH_COVERAGE = 0
# 单轮偶发失败（429 / 5xx / 读超时）先原地重试几次，别让整条链断在这里
AUTO_RETRY_LIMIT = 1
AUTO_RETRY_DELAY = 3
# 定向任务（用户点名要某一件东西）自动继续最多跑这么多轮：
# 一件事该做完就做完，跑不完说明卡住了，接着跑只会把同一句话重复一遍。
FOCUS_MAX_ROUNDS = 6
# 页面断开超过这么久（没有任何订阅者）就不再往下接龙：人已经走了，接着跑纯烧额度。
# 阈值给得宽：正常重连是秒级，切去别的组看一眼更不该被当成走人。
# 前端切组时也会把正在跑那一栏的流留着，正常情况下根本走不到这条。
AUTO_OFFLINE_PAUSE = 1800
# 能力还没验完时，页面断开的容忍时间拉长：这是用户交办到底的活，不能按半小时掐
AUTO_OFFLINE_PAUSE_COVERAGE = 6 * 3600
# 这些工具只是「看一眼」，不改变任何东西；整轮只有它们时按「只查不干」对待
QUERY_ONLY_TOOLS = {
    "list_capabilities",
    "platform_overview",
    "list_assets",
    "list_scans",
    "get_scan",
    "list_findings",
    "list_connectors",
    "list_dir",
    "read_file",
    "read_memory",
    "search_memory",
}


class _Run:
    """一个会话当前这一批执行（可能是很多轮自动继续）。

    关键点：它**不挂在 HTTP 请求上**。请求只是订阅者之一，浏览器断了、
    代理超时了、笔记本合上了，后台该跑的轮次照跑；重新连上来接上 `after`
    就能把漏掉的事件补齐。以前把执行塞在请求生成器里，请求一断就
    `worker.cancel()`，表现出来就是「自动继续只跑一轮就没了」。
    """

    __slots__ = ("session_id", "events", "seq", "subs", "task", "done", "empty_since")

    def __init__(self, session_id: int):
        self.session_id = int(session_id)
        self.events: list[dict[str, Any]] = []
        self.seq = 0
        self.subs: set[asyncio.Queue] = set()
        self.task: asyncio.Task | None = None
        self.done = False
        # 最后一个订阅者走掉的时间：用来判断「人是不是已经离开很久了」
        self.empty_since: float | None = None


_RUNS: dict[int, _Run] = {}
_RUN_END = object()
# 事件缓冲上限：一次长测可能上千条，留够回放又不至于吃内存
RUN_BUFFER_MAX = 6000


def _publish(run: _Run, event: Any) -> None:
    if not isinstance(event, dict):
        return
    run.seq += 1
    item = dict(event)
    item["seq"] = run.seq
    run.events.append(item)
    if len(run.events) > RUN_BUFFER_MAX:
        del run.events[: RUN_BUFFER_MAX // 3]
    for queue in list(run.subs):
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:  # 订阅者自己太慢，丢这一条不影响别人
            pass


def _finish_run(run: _Run) -> None:
    run.done = True
    for queue in list(run.subs):
        try:
            queue.put_nowait(_RUN_END)
        except asyncio.QueueFull:
            pass


def start_run(session_id: int, events) -> _Run:
    """把一段事件流放到后台跑，返回可反复订阅的运行对象。"""
    # 唤醒同伴要回到事件循环里调度：这里每次都记下当前循环，
    # 不能只在「建组 / 发消息」两个接口里记——重启后从别的入口起的轮次
    # （比如批准一个待确认操作）也要能把情报叫醒对方，否则只能等下一轮才读到。
    global _LOOP
    try:
        _LOOP = asyncio.get_running_loop()
    except RuntimeError:  # 没有运行中的循环（理论上到不了这里）：保持原样
        pass
    old = _RUNS.get(int(session_id))
    if old and old.task and not old.task.done():
        # 同一会话不允许两批并行：先真的停掉上一批（含后台命令）
        old.task.cancel()
        cancel_agent(session_id, "已开始新一轮执行")
        # 这是平台自己打断，不是用户点的「停止」——别让自动继续因此收手
        clear_auto_stop(session_id)

    run = _Run(session_id)
    _RUNS[int(session_id)] = run

    async def pump() -> None:
        try:
            async for event in events:
                _publish(run, event)
        except asyncio.CancelledError:
            _publish(run, {"type": "cancelled", "message": "已停止这一轮执行"})
            raise
        except Exception as exc:  # 任何异常都要让订阅者收到一句话，不能静默
            _publish(
                run, {"type": "error", "message": f"助手执行异常：{type(exc).__name__}: {exc}"}
            )
        finally:
            _finish_run(run)

    run.task = asyncio.create_task(pump())
    return run


async def run_events(run: _Run, after: int = 0):
    """订阅一次运行：先补齐 after 之后的历史事件，再跟着往后推。

    产出 `None` 表示该发心跳了（模型久不出字时防止代理掐连接）。
    """
    queue: asyncio.Queue = asyncio.Queue(maxsize=2048)
    run.subs.add(queue)
    run.empty_since = None
    try:
        for item in list(run.events):
            if int(item.get("seq") or 0) > after:
                yield item
        # 上面那份 `list(run.events)` 是「订阅这一刻」的快照。后台轮次可能恰好在
        # 快照之后、收尾之前又 publish 了一批事件——它们已经进了队列。这里不能只看
        # `run.done` 就发 stream_end：那样会把这批中间事件整轮丢掉（表现为自动继续
        # 只回一句就没了）。先把队列里积压的吐完，再判断是否真的收尾。
        while True:
            try:
                item = queue.get_nowait()
            except asyncio.QueueEmpty:
                if run.done:
                    yield {"type": "stream_end", "seq": run.seq}
                    return
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=SSE_HEARTBEAT_SECONDS)
                except asyncio.TimeoutError:
                    yield None
                    continue
            if item is _RUN_END:
                yield {"type": "stream_end", "seq": run.seq}
                return
            if int(item.get("seq") or 0) <= after:
                continue
            yield item
    finally:
        run.subs.discard(queue)
        if not run.subs:
            run.empty_since = time.monotonic()


def _sse_stream(run: _Run, after: int = 0):
    async def body():
        async for item in run_events(run, after):
            if item is None:
                yield ": ping\n\n"
                continue
            yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"

    return StreamingResponse(
        body(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def auto_settings() -> tuple[bool, str]:
    data = get_settings()
    enabled = str(data.get("auto_continue") or "false").lower() in ("1", "true", "yes", "on")
    text = str(data.get("auto_continue_text") or AUTO_TEXT_DEFAULT).strip() or AUTO_TEXT_DEFAULT
    return enabled, text[:AUTO_TEXT_MAX]


@router.get("/auto")
async def read_auto(user=Depends(get_current_user)):
    enabled, text = auto_settings()
    return {"enabled": enabled, "text": text, "max_rounds": 0, "idle_limit": AUTO_IDLE_LIMIT}


@router.post("/auto")
async def save_auto(payload: AutoIn, user=Depends(get_current_user)):
    """自动继续：跑完一轮就把这句预设话当成用户消息发出去，让模型接着干。

    次数不设上限（用户明确要求），但有两个刹车：连续 3 轮没有任何新动作就停；
    出现待确认的操作或选择题时先停下等用户拍板。
    """
    text = (payload.text or "").strip()[:AUTO_TEXT_MAX] or AUTO_TEXT_DEFAULT
    set_settings({"auto_continue": "true" if payload.enabled else "false", "auto_continue_text": text})
    if payload.enabled:
        # 重新打开开关 = 他愿意让它接着跑：之前点过「停止」留下的标记要一并作废，
        # 否则第一轮结束就收手，表现出来就是「开了自动继续却只跑一次」。
        clear_auto_stops()
    return {"ok": True, "enabled": payload.enabled, "text": text}


def _session(session_id: int, username: str):
    with db() as conn:
        row = conn.execute("SELECT * FROM chat_sessions WHERE id=?", (session_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="会话不存在")
    if row["username"] and row["username"] != username:
        raise HTTPException(status_code=403, detail="无权访问该会话")
    return row


def _budget_of(pair: dict) -> int:
    """取协同预算：这一列是整数（-1 表示不限）。

    直接 int() 的话，库里存进一个非数字（比如老版本留下的 JSON 串），
    这个接口就会 500，而它只是两栏页轮询用的状态接口——
    一挂掉，前端的轮询直接断，界面看着就是「一直在跳但没动静」。
    这里兜住：读不出数就当成不限，不让一个脏数据把整条链路拖垮。
    """
    try:
        return int(pair.get("peer_budget") or 0)
    except (TypeError, ValueError):
        return -1


@router.get("/status")
async def chat_status():
    providers = ready_providers()
    setup = provider_setup()
    llm = pick_llm()
    if not llm:
        return {"available": False, "provider": "", "model": "", "providers": [], "setup": setup}
    return {
        "available": True,
        "provider": llm.name,
        "model": llm.model,
        "key": llm.key,
        "default": llm.key,
        "providers": providers,
        "setup": setup,
    }


@router.get("/sessions")
async def list_sessions(user=Depends(get_current_user)):
    username = user.get("u", "")
    with db() as conn:
        rows = conn.execute(
            """SELECT s.id, s.title, s.created_at, s.updated_at,
                      (SELECT COUNT(*) FROM chat_messages m
                        WHERE m.session_id=s.id AND m.role IN ('user','assistant')) AS message_count
               FROM chat_sessions s WHERE s.username=? AND COALESCE(s.pair_id, 0)=0
               ORDER BY s.updated_at DESC, s.id DESC LIMIT 50""",
            (username,),
        ).fetchall()
    return [dict(r) for r in rows]


@router.post("/sessions")
async def create_session(payload: SessionIn, user=Depends(get_current_user)):
    title = payload.title.strip()[:60] or "新会话"
    ts = now_iso()
    username = user.get("u", "")
    # 换会话就等于离开上一件事：把他名下还在跑的轮次真正停掉，
    # 否则新会话里显示"空闲"，旧会话的命令还在后台跑（用户看到的就是"原来的任务还在执行"）
    cancelled = _cancel_user_runs(username)
    with db() as conn:
        cursor = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            (title, username, ts, ts),
        )
        session_id = cursor.lastrowid
    return {"id": session_id, "title": title, "created_at": ts, "cancelled": cancelled}


def _cancel_user_runs(username: str) -> list[int]:
    """停掉这个用户名下所有还在跑的会话，返回被停掉的会话 id。"""
    if not username:
        return []
    with db() as conn:
        rows = conn.execute(
            "SELECT id FROM chat_sessions WHERE username=?", (username,)
        ).fetchall()
    stopped: list[int] = []
    for row in rows:
        session_id = int(row["id"])
        if agent_running(session_id) and cancel_agent(session_id, "已切换到新会话，上一轮执行已停止"):
            stopped.append(session_id)
        run = _RUNS.get(session_id)
        if run and run.task and not run.task.done():
            run.task.cancel()
            if session_id not in stopped:
                stopped.append(session_id)
    return stopped


@router.post("/sessions/{session_id}/stop")
async def stop_session(session_id: int, user=Depends(get_current_user)):
    """真正停止一轮执行：不只是断开前端连接，还停掉循环与后台命令。

    执行已经不在请求上了，所以这里必须同时把后台 task 叫停——
    否则用户点了停止，界面停了、后台还在跑（甚至跑完还发「继续」）。
    """
    _session(session_id, user.get("u", ""))
    mark_auto_stop(session_id, "用户点了停止")
    stopped = cancel_agent(session_id)
    run = _RUNS.get(int(session_id))
    if run and run.task and not run.task.done():
        run.task.cancel()
        stopped = True
    return {"ok": True, "stopped": stopped}


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: int, user=Depends(get_current_user)):
    _session(session_id, user.get("u", ""))
    run = _RUNS.pop(int(session_id), None)
    if run and run.task and not run.task.done():
        run.task.cancel()
    with db() as conn:
        conn.execute("DELETE FROM chat_messages WHERE session_id=?", (session_id,))
        conn.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))
        _purge_session_side_rows(conn, session_id)
    forget_session_findings(session_id)
    return {"ok": True}


def _purge_session_side_rows(conn, session_id: int) -> None:
    """删会话 / 删协同组时，把挂在 session_id 上的附属记录一起清掉。

    以前只删 chat_messages 与 chat_sessions，chat_domains / chat_auto_stop /
    coverage_marks / chat_actions / chat_choices / chat_grants 会留一堆指向
    已删会话的孤儿行，越积越多。
    """
    sid = int(session_id)
    for table in (
        "chat_domains", "chat_auto_stop", "coverage_marks",
        "chat_actions", "chat_choices", "chat_grants",
    ):
        conn.execute(f"DELETE FROM {table} WHERE session_id=?", (sid,))


@router.delete("/sessions/{session_id}/messages")
async def clear_session_messages(session_id: int, user=Depends(get_current_user)):
    """只清这一栏的对话记录：会话本身、配对关系、记忆和工作目录都不动。

    用户要的是「把这一栏翻篇」，不是删会话，所以清完还能接着在同一栏里说话。
    跑着的时候不让清：正跑着的轮次会把消息再写回来，清不干净。
    """
    _session(session_id, user.get("u", ""))
    if agent_running(int(session_id)):
        raise HTTPException(status_code=400, detail="这一栏还在跑，先点停止再清空")
    with db() as conn:
        cleared = conn.execute(
            "DELETE FROM chat_messages WHERE session_id=?", (int(session_id),)
        ).rowcount
        # 挂着的确认卡片与选择题跟着一起清，否则界面上会留一张点不动的卡
        conn.execute("DELETE FROM chat_actions WHERE session_id=?", (int(session_id),))
        conn.execute("DELETE FROM chat_choices WHERE session_id=?", (int(session_id),))
        conn.execute(
            "UPDATE chat_sessions SET updated_at=? WHERE id=?", (now_iso(), int(session_id))
        )
    forget_session_findings(int(session_id))
    audit(user.get("u", ""), "chat_clear", f"清空会话 #{session_id} 的对话记录（{int(cleared or 0)} 条）")
    return {"ok": True, "cleared": int(cleared or 0)}


READ_ONLY_TOOLS = {
    "read_file",
    "read_memory",
    "search_memory",
    "list_findings",
    "get_scan",
    "list_assets",
    "list_scans",
    "platform_overview",
    "list_connectors",
}


def _action_label(item: dict) -> str:
    """确认卡片上的中文标签：看敏感原文的、删除的、写入的，其他按工具归类。"""
    if (item.get("args") or {}).get("__reveal_sensitive"):
        return "查看敏感内容"
    summary = str(item.get("summary") or "")
    return confirm_label(item.get("tool_name", ""), summary)


def _progress_item_level(item: dict) -> str:
    """优先用落库时记下的等级：冷却期内被降级的关键说法，回放时也要保持普通样式。"""
    stored = str(item.get("level") or "")
    if stored:
        return stored
    # 老数据没有 level 列：读记忆那句「正在读取记忆」按进行中处理，回放时才不会留成两条
    content = str(item.get("content") or "")
    if content.startswith("正在读取"):
        return "loading"
    return progress_level(content)


_PROGRESS_NOISE = re.compile(r"[\s\u3000]+")


def _progress_same_key(text: str) -> str:
    """回放时判「同一句」用：和实时那套一致，空白与句尾标点不算差别。"""
    return _PROGRESS_NOISE.sub("", str(text or "")).strip("。．.,，、；;：:！!？?…-—~·").lower()


# 回放去重的窗口：和实时播报一致（agent.PROGRESS_DEDUP_SECONDS）。
# 只压「三分钟内刚说过」的那几句；隔久了再说同样的话是新的播报，不能吃掉。
PROGRESS_REPLAY_SECONDS = 180.0


def _progress_stamp(item: dict) -> datetime | None:
    raw = str(item.get("created_at") or "")
    try:
        return datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _collapse_progress(messages: list[dict]) -> list[dict]:
    """回放与实时完全一致：每一步的进展都留下。

    进展本身就是用户回看「模型做了什么」的唯一凭据，所以一条都不删；只把同一件事
    的「正在做」和「做完了」合掉一条（读记忆时会出现），避免两行说同一件事。
    旧版本留下的 role='tool' 痕迹不再展示。
    """
    out: list[dict] = []
    # 最近说过的几句：重复播报未必挨着（A、B、A、B 交替），只比上一条会漏
    recent: list[str] = []
    last_ts: datetime | None = None
    for item in messages:
        role = item.get("role")
        if role == "tool":
            continue
        if role == "progress":
            content = str(item.get("content") or "")
            level = _progress_item_level(item)
            item["level"] = level
            # 时间一跳过窗口就把窗口清空：一小时后又说了同样一句，实时那边本来就会播，
            # 回放却按整个会话压掉，用户刷新后看到的就是「过程少了几行」。
            ts = _progress_stamp(item)
            if ts is not None:
                if last_ts is not None and (ts - last_ts).total_seconds() > PROGRESS_REPLAY_SECONDS:
                    recent.clear()
                last_ts = ts
            prev = out[-1] if out else None
            prev_is_progress = bool(prev) and prev.get("role") == "progress"
            # 旧版本在跨轮重复播报时会把同一句连着存好几遍：回放只留一条，
            # 不然打开历史记录还是四条一模一样的「关键发现」
            key = _progress_same_key(content)
            if prev_is_progress and str(prev.get("content") or "") == content:
                continue
            if key and key in recent:
                continue
            # 只有一种合并：「正在读取记忆」等它读完后，被紧跟的那条结果顶掉。
            # 反过来（结果已经出来、又来了条 loading）不能顶——那会把上一条真进展吃掉，
            # 回放就比实时少了几行，用户看到的就是「刷新之后过程不见了」。
            if prev_is_progress and prev.get("level") == "loading" and level != "loading":
                out[-1] = item
            else:
                out.append(item)
            if key:
                recent.append(key)
                if len(recent) > 12:
                    recent.pop(0)
            continue
        out.append(item)
    return out


@router.get("/sessions/{session_id}")
async def get_session(session_id: int, user=Depends(get_current_user)):
    row = _session(session_id, user.get("u", ""))
    with db() as conn:
        messages = conn.execute(
            """SELECT id, role, content, level, created_at
               FROM chat_messages
               WHERE session_id=? AND role IN ('user','assistant','progress','finding')
               ORDER BY id""",
            (session_id,),
        ).fetchall()
    pending = pending_actions(session_id)
    # 同一件事只给一张卡（历史上可能残留重复的待确认记录）
    seen: set[str] = set()
    unique_pending: list[dict] = []
    for item in pending:
        key = json.dumps(
            [item.get("tool_name"), item.get("args") or {}], ensure_ascii=False, sort_keys=True, default=str
        )
        if key in seen:
            continue
        seen.add(key)
        unique_pending.append(item)
    run = _RUNS.get(int(session_id))
    return {
        "id": row["id"],
        "title": row["title"],
        # 切走再切回来 / 刷新页面：这一批还在后台跑的话，前端直接接上，不用重发消息
        "running": bool(run and run.task and not run.task.done()),
        "seq": run.seq if run else 0,
        "messages": _collapse_progress([dict(r) for r in messages]),
        "pending": [
            {
                "id": item["id"],
                "tool": item["tool_name"],
                "summary": item["summary"],
                "label": _action_label(item),
                "args": item.get("args") or {},
            }
            for item in unique_pending
        ],
        "choices": [
            {
                "id": item["id"],
                "question": item["question"],
                "options": item["options"],
                "allow_custom": item["allow_custom"],
            }
            for item in pending_choices(session_id)
        ],
    }


@router.get("/sessions/{session_id}/coverage")
async def session_coverage(session_id: int, user=Depends(get_current_user)):
    """这个会话的能力覆盖情况：勾了几项、验了几项、还剩哪些。"""
    _session(session_id, user.get("u", ""))
    return {
        "summary": coverage.summary(session_id),
        "items": coverage.plan(session_id),
    }


@router.post("/sessions/{session_id}/interject")
async def interject_message(session_id: int, payload: MessageIn, user=Depends(get_current_user)):
    """AI 正在思考时用户的补充输入：不下发新任务，只把话插进当前这一轮。

    返回 delivered=True 表示已送进正在运行的任务（会优先于原任务执行）；
    False 表示当前没有在跑的轮次，调用方应退回普通发送流程。
    """
    row = _session(session_id, user.get("u", ""))
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="消息不能为空")

    if not push_interjection(session_id, content):
        return {"delivered": False, "busy": False}

    ts = now_iso()
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
            (session_id, "user", content, ts),
        )
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM chat_messages WHERE session_id=? AND role='user'",
            (session_id,),
        ).fetchone()["c"]
        if count == 1 and row["title"] in ("", "新会话"):
            conn.execute(
                "UPDATE chat_sessions SET title=?, updated_at=? WHERE id=?",
                (content[:24], ts, session_id),
            )
        else:
            conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (ts, session_id))
    return {"delivered": True, "busy": agent_busy(session_id)}


@router.post("/sessions/{session_id}/messages")
async def post_message(session_id: int, payload: MessageIn, user=Depends(get_current_user)):
    row = _session(session_id, user.get("u", ""))
    username = user.get("u", "")
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="消息不能为空")

    # 用户自己发话了：自动继续的「已停止」标记作废，该接着跑就接着跑
    clear_auto_stop(session_id)
    clear_auto_stop_mark(session_id)
    ts = now_iso()
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
            (session_id, "user", content, ts),
        )
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM chat_messages WHERE session_id=? AND role='user'",
            (session_id,),
        ).fetchone()["c"]
        if count == 1 and row["title"] in ("", "新会话"):
            conn.execute(
                "UPDATE chat_sessions SET title=?, updated_at=? WHERE id=?",
                (content[:24], ts, session_id),
            )
        else:
            conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (ts, session_id))

    # 用户回答了选择题：把待选状态关掉，避免刷新后重复出现
    for item in pending_choices(session_id):
        decide_choice(int(item["id"]), content)

    # 有待确认的敏感操作时，直接回「确认 / 取消」也能生效
    pending = pending_actions(session_id)
    if pending:
        latest = get_action(int(pending[-1]["id"])) or {}
        if _is_affirmative(content):
            return _sse_stream(start_run(session_id, _decide_events(latest, True, payload.provider, username)))
        if any(hint in content.strip().lower() for hint in NEGATIVE_HINTS) and len(content.strip()) <= 12:
            return _sse_stream(start_run(session_id, _decide_events(latest, False, payload.provider, username)))

    # 这段执行放进后台跑：请求断掉（浏览器切后台、代理超时、网络抖一下）
    # 只是少了一个订阅者，轮次照跑，重连上来还能把漏掉的补齐。
    run = start_run(session_id, _auto_loop(session_id, username, payload.provider))
    return _sse_stream(run, 0)


@router.get("/sessions/{session_id}/stream")
async def resume_stream(session_id: int, after: int = 0, user=Depends(get_current_user)):
    """续传：把 after 之后的事件补齐，然后继续跟随。

    前端连接断了就带着自己的 lastSeq 重新连这里，不用重发消息、也不会重复跑。
    """
    _session(session_id, user.get("u", ""))
    run = _RUNS.get(int(session_id))
    if not run:
        async def closed():
            yield f"data: {json.dumps({'type': 'stream_end', 'reason': 'no_run'}, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            closed(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
    return _sse_stream(run, max(0, int(after or 0)))


def _activity(session_id: int) -> tuple[int, int, int]:
    """这一轮到底有没有往前走。

    看三样「落地的东西」：新归档了几条漏洞、新上报了几项能力结论，
    以及审计里新增了几条动作——AI 发过包（`http_request`）、跑过命令、
    写过文件都会落一条，这些才算真干活。
    不数进展条数——进展每轮都会多几句，拿它判「有进展」等于永远判有，
    空转保护就形同虚设。
    漏洞按组算：P/L/M 三组同时跑时，别的组归档一条不能算成这一组往前走。
    """
    pair = pairs.pair_for_session(int(session_id))
    pair_id = int((pair or {}).get("id") or 0)
    with db() as conn:
        if pair_id:
            findings = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE source='ai-agent' AND pair_id=?",
                (pair_id,),
            ).fetchone()["c"]
        else:
            findings = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE source='ai-agent'"
            ).fetchone()["c"]
        actions = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
    return int(findings), coverage.summary(session_id)["done"], int(actions)


def _append_user_message(session_id: int, text: str, level: str = "auto") -> None:
    """自动继续发出去的那句话：和手打的一样入库，只多一个 level=auto 的标记。

    标记落在库里，刷新回放时还能认出「这句是平台替你发的」，不会和你说的话混在一起。
    """
    ts = now_iso()
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (session_id, "user", text, level, ts),
        )
        conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (ts, session_id))


def _append_progress(session_id: int, text: str, level: str = "step") -> None:
    """把平台自己的结论也落库：刷新、换设备回看时，「为什么停」不能凭空消失。"""
    ts = now_iso()
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, level, created_at) VALUES (?,?,?,?,?)",
            (session_id, "progress", text, level, ts),
        )
        conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (ts, session_id))


def _auto_end(session_id: int, reason: str, rounds: int) -> dict[str, Any]:
    """自动继续收口：事件 + 落库各一份，界面和回放都看得到原因。"""
    _append_progress(session_id, f"自动继续结束：{reason}（共 {rounds} 轮）")
    return {"type": "auto_end", "reason": reason, "rounds": rounds}


def _brief_failure(text: str, limit: int = 60) -> str:
    """把模型 / 引擎的报错压成一句短话，附在「自动继续结束」的原因后面。

    以前只说「模型接口连续报错」，用户不知道是没额度、被限流还是接口 500，
    只能来问「怎么显示执行失败然后就停了」。现在把最近一次的原因带出来。
    """
    value = " ".join(str(text or "").split())
    if not value:
        return ""
    for prefix in ("模型调用失败：", "模型接口报错：", "这一轮执行中断："):
        if value.startswith(prefix):
            value = value[len(prefix):].strip()
    value = value.strip("{}[] \"'")
    if len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


# ---------------- 断点续跑：被打断之后，没验完的能力接着验 ----------------
# 服务重启 / 进程被杀 / 平台自己叫停，都会让一条自动继续停在半路。用户看到的是
# 「我勾的能力还没测完，它自己停了」——这不行。这里把「该不该接着跑」记进库里：
# 用户点过停止的会话落一行 chat_auto_stop，重启后跳过；其余没验完的，起来接着跑。


def mark_auto_stop(session_id: int, reason: str = "") -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_auto_stop (session_id, at, reason) VALUES (?,?,?) "
            "ON CONFLICT(session_id) DO UPDATE SET at=excluded.at, reason=excluded.reason",
            (int(session_id), now_iso(), str(reason or "")[:200]),
        )


def clear_auto_stop_mark(session_id: int) -> None:
    with db() as conn:
        conn.execute("DELETE FROM chat_auto_stop WHERE session_id=?", (int(session_id),))


def resume_candidates(hours: int = 24) -> list[dict[str, Any]]:
    """哪些会话该接着跑：有用户任务、勾了能力还没验完、没被点名停过、最近还在动。"""
    if not auto_settings()[0]:
        return []
    out: list[dict[str, Any]] = []
    with db() as conn:
        rows = conn.execute(
            "SELECT s.id AS id, s.username AS username, MAX(m.created_at) AS last_at "
            "FROM chat_sessions s JOIN chat_messages m ON m.session_id=s.id AND m.role='user' "
            "WHERE s.id NOT IN (SELECT session_id FROM chat_auto_stop) "
            "AND COALESCE(m.level,'') != 'auto' "
            "GROUP BY s.id HAVING last_at >= datetime('now','localtime',?)",
            (f"-{int(hours)} hours",),
        ).fetchall()
    for row in rows:
        sid = int(row["id"])
        if sid in _RUNS:
            continue
        data = coverage.summary(sid)
        if not data["selected"] or data["pending"] <= 0:
            continue
        out.append({"id": sid, "username": str(row["username"] or ""), "pending": data["pending"]})
    return out


def _session_provider(session_id: int) -> str:
    with db() as conn:
        row = conn.execute(
            "SELECT provider FROM chat_lanes WHERE session_id=? AND provider!='' LIMIT 1",
            (int(session_id),),
        ).fetchone()
    return str((row or {})["provider"] or "") if row else ""


async def resume_interrupted() -> list[int]:
    """启动时把被打断的活接回来。返回真的续上的会话 id。"""
    resumed: list[int] = []
    try:
        await asyncio.sleep(3)   # 等库和调度起来
        for item in resume_candidates():
            sid = int(item["id"])
            if sid in _RUNS:
                continue
            _append_progress(sid, f"服务重启过，接着把没验完的能力补齐（还剩 {item['pending']} 项）")
            start_run(sid, _auto_loop(sid, item["username"], _session_provider(sid)))
            resumed.append(sid)
    except Exception:   # 续跑失败不能拖垮启动
        return resumed
    return resumed


def _idle_cap(ledger_open: bool) -> int:
    """空转多少轮才收手；返回 0 表示「不收手」。

    用户的要求是「自动继续不会停」：只要勾选的能力还有没验完的，空转多少轮都接着发，
    只把提醒一次次加重。全部验完之后才回到普通的 6 轮空转保护。
    """
    return AUTO_IDLE_LIMIT_WITH_COVERAGE if ledger_open else AUTO_IDLE_LIMIT


def has_user_task(session_id: int) -> bool:
    """这一栏有没有收到过「用户手打的任务」。

    自动继续发出去的那句是 level=auto，不算任务：它会落成 user 消息，
    但不能拿来证明「用户让这一栏干活了」。
    """
    with db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM chat_messages "
            "WHERE session_id=? AND role='user' AND COALESCE(level,'')!='auto'",
            (int(session_id),),
        ).fetchone()
    return bool(row and row["c"])


async def _auto_loop(
    session_id: int, username: str, provider: str, max_rounds: int = 0, peer_depth: int = 0
):
    """一条用户消息进来后可能连着跑很多轮——这就是「自动继续」。

    每轮结束按顺序判断：开关还开着吗、用户停过吗、有没有等他拍板的事、
    这一轮到底往前走没有。都通过就把预设提示词**原样当成用户消息**发出去
    （所以对话里会看到这条气泡，和手打的一模一样），并把「能力台账还剩哪几项」
    作为平台提示一并交下去。

    次数不设上限（用户要的就是这个），刹车只有三个：
    1. 出现待确认操作 / 选择题 / 用户点过停止 → 立刻停，等他拍板；
    2. 台账已清空、且连续 6 轮没有任何落地动作（没发包、没跑命令、没写文件、没归档、没上报能力）→ 停，并说明停在哪；
    3. 自动继续被关掉、或这一轮被取消 / 报错 → 收手。
    **台账没清空时第 2 条不生效**：勾了能力没验完，空转多少轮都接着发下一轮——
    以前到这里就按「连续 20 轮空转」收手，用户看到的正是「只自动继续了一两次就不动了」。
    只要这一轮真动过手，就接着发下一轮——不再因为「这一轮没新归档」而提前收口。
    """
    round_index = 0
    idle = 0
    note = ""
    retried = 0
    # 同一个任务里说过的进展：跨轮共享，同一个请求反复失败时不会一圈圈重播同一句
    chain_seen: set[str] = set()
    # 连续几轮「一句新的都没有、全在重复上一轮」：这是原地打转，不是往前走
    repeat_rounds = 0
    # 闸门一：没收到用户任务的栏，谁也不许开工。
    # 同伴同步过来的进展只是情报，不是「可以自己找活干」的许可。
    if not has_user_task(session_id):
        yield {
            "type": "auto_end",
            "reason": "这一栏还没收到你的任务，先不动手；同伴的进展已经记进协同对话，等你安排",
            "rounds": 0,
        }
        return
    while True:
        round_index += 1
        before = _activity(session_id)
        cancelled = False
        failed = False
        failed_text = ""
        # 这一轮到底动了几次手：由引擎回填，比只在库里找痕迹可靠
        # （有些工具不落审计，只看库会把「刚测完一轮」误判成空转）
        stats: dict[str, Any] = {
            "tool_calls": 0,
            "test_actions": 0,
            "tools": [],
            "new_lines": 0,
            "repeat_lines": 0,
        }
        try:
            async for event in run_agent(
                session_id,
                username,
                provider,
                resume_note=note,
                stats=stats,
                seen_lines=chain_seen,
                peer_depth=peer_depth,
            ):
                kind = event.get("type")
                if kind in ("cancelled", "stopped"):
                    cancelled = True
                elif kind == "error":
                    failed = True
                    failed_text = str(event.get("message") or event.get("content") or "")
                elif kind == "progress":
                    # 双模型协同时，把每一步落到共享目录的进度文件里：
                    # 同伴下一轮就能读到，不用互相问「你做到哪了」
                    shared.log(session_id, "progress", str(event.get("content") or ""))
                elif kind == "finding":
                    card = event.get("finding") or {}
                    text = (
                        f"{card.get('severity') or ''} {card.get('title') or ''}".strip()
                        + (f" · {card.get('url')}" if card.get("url") else "")
                    )
                    # 两条路都走：一条留给下一轮的「同伴进度」，一条直接贴进协同对话，
                    # 这样「我这栏发现了什么」对方和用户都看得见
                    shared.log(session_id, "finding", text)
                    pairs.note_finding(session_id, card)
                yield event
        except asyncio.CancelledError:
            # 用户点了停止 / 平台要开新一批：这是主动打断，不能当成「接口报错」去重试
            raise
        except Exception as exc:
            # 引擎外面兜底：模型连接直接抛异常（502、DNS、超时）时，
            # 以前这个异常会穿透整个循环，整条自动继续当场断掉、连重试都没有。
            # 现在按「这一轮失败」处理，交给下面的重试分支。
            failed = True
            yield {"type": "error", "message": f"这一轮执行中断：{type(exc).__name__}: {exc}"}
        note = ""
        calls = int(stats.get("tool_calls") or 0)
        used = {str(name) for name in (stats.get("tools") or [])}

        enabled, text = auto_settings()
        if not enabled:
            if round_index > 1:
                yield _auto_end(session_id, "自动继续已关闭", round_index)
            return
        if cancelled:
            # 以前这里是静默 return：用户只看到「自动继续了一次就不动了」，
            # 连一句为什么都没有。现在每一处退出都留话。
            yield _auto_end(session_id, "这一轮被停止了，自动继续不再接龙", round_index)
            return
        if failed:
            # 429 / 5xx / 读超时这类偶发失败不该把整条链断在这里：
            # 原地重试一次，成功了接着跑，仍失败才收手并说清原因。
            if retried < AUTO_RETRY_LIMIT:
                retried += 1
                round_index -= 1  # 重试不算新的一轮
                wait = RATE_LIMIT_RETRY_WAIT if _rate_limit_error(failed_text) else AUTO_RETRY_DELAY
                yield {
                    "type": "status",
                    "message": f"这一轮模型接口报错，正在第 {retried} 次重试（不算新一轮）…",
                }
                note = "【平台提示】上一轮模型请求失败，请从中断处继续，不要重复已经完成的工作。"
                await asyncio.sleep(wait)
                continue
            last_error = _brief_failure(failed_text)
            reason = "模型接口连续报错，自动继续先停下"
            if last_error:
                reason += f"（最近一次：{last_error}）"
            reason += "；重新发一句话就能接着跑，一直不通就去「API 中心」点一次检测"
            yield _auto_end(session_id, reason, round_index)
            return
        retried = 0
        # 这一栏办的是问答（用户只要一段文字、不让动手）：答完就收口，
        # 不再一节节替他发「继续」，也不拿能力台账把问答拖回渗透清单。
        task_plan = intent_engine.classify(intent_engine.session_task_text(session_id))
        if task_plan.get("chat_only"):
            return
        if auto_stopped(session_id):
            yield _auto_end(session_id, "你点了停止，自动继续已关掉", round_index)
            return
        # 人已经离开很久（关页面 / 休眠）：这一轮跑完就不再接龙，别在后台空烧额度。
        # 但「勾了能力还没验完」是用户明确交办的活——按半小时就掐，他回来只会看到
        # 「测到一半自己停了」。这种情况放宽到 6 小时，够它把清单跑完。
        ledger_now = coverage.summary(session_id)
        ledger_pending = bool(ledger_now["selected"]) and ledger_now["pending"] > 0
        offline_limit = AUTO_OFFLINE_PAUSE_COVERAGE if ledger_pending else AUTO_OFFLINE_PAUSE
        run = _RUNS.get(int(session_id))
        if (
            run
            and not run.subs
            and run.empty_since
            and time.monotonic() - run.empty_since > offline_limit
        ):
            yield _auto_end(
                session_id,
                f"页面断开已超过 {int(offline_limit // 3600) if offline_limit >= 3600 else int(offline_limit // 60)} "
                f"{'小时' if offline_limit >= 3600 else '分钟'}，自动继续先暂停（不替你白烧额度）；"
                "重新打开会话就能接着跑",
                round_index,
            )
            return
        # 等你拍板的事不能替你做主
        if pending_actions(session_id) or pending_choices(session_id):
            yield _auto_end(session_id, "有一件事等你确认，自动继续先停下", round_index)
            return

        after = _activity(session_id)
        # 「往前走」的判据放宽到三条，命中一条就算在干活：
        #   ① 归档了新漏洞 / 上报了新能力结论；② 审计里多了动作（发包、命令、写文件）；
        #   ③ 这一轮调用过真正干活的工具（发包、跑命令、写文件、改状态……）。
        # 以前只认 ①②，结果「整轮都在发包但还没归档」的轮次被判空转，
        # 连续几轮就自动停了：用户看到的就是「自动发了两次就不动了」。
        landed = after != before
        query_only = bool(used) and used.issubset(QUERY_ONLY_TOOLS)
        moved = landed or (calls > 0 and not query_only)
        summary_now = coverage.summary(session_id)
        # 这一栏被交办的到底是「整体测一遍」还是「只要某一件东西」：
        # 定向任务不拿台账当收手/接龙的条件，否则用户点名要一个接口的漏洞链，
        # 平台也会一轮轮按清单往下推——就是他抱怨的「不听话，跑死流程」
        focused = task_plan["kind"] == "focus"
        ledger_open = (
            bool(summary_now["selected"]) and summary_now["pending"] > 0
            and not focused and not task_plan.get("chat_only")
        )
        cap = _idle_cap(ledger_open)
        idle = 0 if moved else idle + 1
        # 原地打转：这一轮确实动了手（不是空转），但一句话都没说出新的——
        # 全是上一轮说过的，说明它在反复打同一个打不通的请求。
        # 以前这种轮次会被当成「有动作」，一轮轮接下去，用户看到的就是
        # 同一条「关键发现」连着出现四次。连续两轮这样就直接停，说清楚停在哪。
        # 但如果这一轮真出了结果（归档了新漏洞 / 推进了能力台账），只是措辞重复，
        # 那是有产出的轮次，不能按打转刹车——「测到了但懒得多说一句」不该被误停。
        # 只看前两项：审计条数每次发包都会涨，拿它判产出等于永远判「有产出」。
        new_lines = int(stats.get("new_lines") or 0)
        repeat_lines = int(stats.get("repeat_lines") or 0)
        produced = after[0] > before[0] or after[1] > before[1]
        if calls > 0 and new_lines == 0 and repeat_lines > 0 and not produced:
            repeat_rounds += 1
        else:
            repeat_rounds = 0
        # 台账还没测完（ledger_open）时，这条「打转刹车」也先不刹：用户明确要全测完，
        # 措辞重复但有动作的轮次不算死循环，一直续到每项都有结论、或撞到硬上限为止。
        if repeat_rounds >= 2 and not ledger_open:
            yield _auto_end(
                session_id,
                "连续两轮都在重复上一轮的进展、没有新结论（多半是同一个请求反复失败），先停下；"
                "换个方向、补一条信息，或者直接把报错贴给我，再发一句话我接着做",
                round_index,
            )
            return
        if cap and idle >= cap:
            reason = f"连续 {idle} 轮没有实质动作（只查不干或干脆没调工具），先停下"
            if summary_now["pending"]:
                reason += f"（能力台账里还剩 {summary_now['pending']} 项没验）"
            yield _auto_end(session_id, reason, round_index)
            return

        # 闸门二：被同伴叫醒的那一轮只处理同伴消息，不许自己接龙。
        # 否则对方随手同步一句，这一栏就顺着能力台账一路跑下去，用户看到的就是「没人下令它自己干」。
        if max_rounds and round_index >= max_rounds:
            yield _auto_end(
                session_id,
                "同伴的消息已经处理完，这一轮不自动接龙；要接着做就自己下发一句话",
                round_index,
            )
            return

        if focused and round_index >= FOCUS_MAX_ROUNDS:
            yield _auto_end(
                session_id,
                f"这件定向任务已经跑了 {round_index} 轮，先停在这里；"
                "还要往下挖就再说一句，我接着沿着这条链做",
                round_index,
            )
            return

        _append_user_message(session_id, text)
        # 先把「马上接着跑」这件事说出来：模型下一轮开口前往往要等几十秒，
        # 没有这句提示，用户会以为自动继续已经停了。
        yield {
            "type": "status",
            "message": (
                f"第 {round_index} 轮结束（本轮动手 {calls} 次），正在发「{text}」开始第 "
                f"{round_index + 1} 轮…"
            ),
        }
        yield {
            "type": "auto_continue",
            "text": text,
            "round": round_index + 1,
            "coverage": coverage.summary(session_id),
        }
        # 下一轮的「继续」不只是两个字：把台账里剩的那几项点名交下去；
        # 上一轮要是没动手，就把「这一轮直接开打」顶到它面前，别让它接着写分析
        note = (
            intent_engine.focus_continue(task_plan)
            if focused
            else coverage.next_batch_prompt(session_id)
        )
        # 自动继续开着的时候，别再拿选择题来「请示方向」——那会让整条链条停在这里等用户点，
        # 表现出来就是「跑两轮就停了」。方向自己定，只有破坏性操作才停。
        if focused:
            steer = (
                "【自动继续进行中 · 定向任务】这一轮还是围着用户点名的那一件东西，"
                "缺哪一步补哪一步；不要转去测能力清单里的其它项，也不要问「要不要继续」。"
                "只有遇到必须用户拍板的破坏性操作时才停下来问。"
            )
        else:
            steer = (
                "【自动继续进行中】能力台账必须逐项测完，直到每一项都有结论为止——没测完不许收口、"
                "不许只写总结。不要再抛选择题（ask_choice）问「接下来测哪个 / 要不要继续」，"
                "按能力权重自己决定下一项，直接动手。只有遇到必须用户拍板的破坏性操作时才停下来问。"
            )
        note = f"{steer}\n\n{note}" if note else steer
        if idle > 0:
            nudge = (
                f"【平台提示·第 {idle + 1} 次】上一轮没有实际动作（没发请求、没跑命令、没归档）。"
                "这一轮不要先总结、不要先复述计划，直接开始动手：第一个工具调用就是发请求或跑命令。"
                "打不通就按工具结果里的 retry_hint 改包重试，试到能说出「为什么这条路走不通」为止。"
            )
            note = f"{nudge}\n\n{note}" if note else nudge


AFFIRMATIVE_HINTS = ("确认", "确定", "同意", "执行", "可以", "好的", "好", "继续", "允许", "ok", "okay", "yes", "go")
NEGATIVE_HINTS = ("不", "别", "取消", "拒绝", "停", "no", "cancel")


def _is_affirmative(text: str) -> bool:
    value = text.strip().lower()
    if not value or len(value) > 30:
        return False
    if any(hint in value for hint in NEGATIVE_HINTS):
        return False
    return any(hint in value for hint in AFFIRMATIVE_HINTS)


async def _decide_events(action: dict, approve: bool, provider: str, username: str):
    """执行/拒绝一个待确认动作，并把结果交回模型继续对话。产出 dict 事件。"""
    session_id = int(action["session_id"])
    tool = action["tool_name"]
    args = action.get("args") or {}
    summary = action.get("summary") or tool
    if approve:
        decide_action(int(action["id"]), "approved")
        try:
            with tool_session(session_id):
                # 用户点过确认：这个动作里的内部标记算可信，看敏感原文的标记才会生效
                result = await dispatch_tool(tool, args, username, trusted=True)
        except Exception as exc:  # 工具异常也要把结果交回模型
            result = {"ok": False, "error": f"工具执行异常：{type(exc).__name__}: {exc}"}
        # 文件、记忆、命令、请求这类结果本身就很长，截太狠等于没执行
        cap = LARGE_RESULT_CHARS if tool in BIG_RESULT_TOOLS else 3000
        note = (
            f"【用户已确认】{summary} 已由平台执行，工具 {tool} 返回："
            f"{json.dumps(result, ensure_ascii=False)[:cap]}\n"
            "请基于该结果继续，不要重复调用同一个工具；关键结论用 **加粗** 标出。"
        )
    else:
        decide_action(int(action["id"]), "rejected")
        note = (
            f"【用户拒绝】用户拒绝执行：{summary}。"
            "不要重试，也不要换参数绕过；改为说明风险、给出只读替代方案或询问下一步。"
        )
        if args.get("__reveal_sensitive") and tool in READ_ONLY_TOOLS:
            # 拒绝查看原文：给模型一份脱敏结果，够它继续分析
            base_args = {k: v for k, v in args.items() if k != "__reveal_sensitive"}
            try:
                with tool_session(session_id):
                    again = await dispatch_tool(tool, base_args, username)
                masked = mask_sensitive(again)
                note += "\n用户只允许使用脱敏内容，以下是脱敏后的结果：" + str(masked)[:2000]
            except Exception as exc:
                note += f"\n（脱敏结果获取失败：{type(exc).__name__}）"

    yield {"type": "status", "message": "正在整理结果…"}
    try:
        async for event in run_agent(session_id, username, provider, resume_note=note):
            yield event
    except Exception as exc:
        yield {"type": "error", "message": f"助手执行异常：{type(exc).__name__}: {exc}"}


@router.post("/actions/{action_id}/decide")
async def decide_pending_action(
    action_id: int, payload: DecideIn, user=Depends(get_current_user)
):
    """确认或拒绝一次敏感操作；确认后立即执行，并把结果交回模型继续。"""
    username = user.get("u", "")
    action = get_action(action_id)
    if not action:
        raise HTTPException(status_code=404, detail="待确认操作不存在")
    if action.get("username") and action["username"] != username:
        raise HTTPException(status_code=403, detail="无权处理该操作")
    if action.get("status") != "pending":
        raise HTTPException(status_code=409, detail="该操作已被处理")

    session_id = int(action["session_id"])
    run = start_run(session_id, _decide_events(action, payload.approve, payload.provider, username))
    return _sse_stream(run, 0)


# ---------------- 双模型协同 ----------------
#
# 两条会话各自跑自己的 Agent（工具、权限、确认卡、能力台账、SSE 全部照旧），
# 配对只负责「绑在一起 + 共享目录 + 一条对话通道 + 唤醒预算」。
# 前端左右两栏各连一条 /sessions/{id}/stream，互不影响，也不会互相抢事件。

class PairIn(BaseModel):
    title: str = ""
    provider_a: str = ""
    provider_b: str = ""
    workdir: str = ""
    # 这一对属于哪个组：P / L / M。只有同组才互相交代
    group_key: str = "P"
    label_a: str = ""
    label_b: str = ""
    # 每一栏用哪份记忆：0 / 留空 = 默认记忆
    memory_a: int = 0
    memory_b: int = 0
    # 这一栏参不参与：关掉一栏就是单模型干活
    active_a: bool = True
    active_b: bool = True

    @field_validator("memory_a", "memory_b", mode="before")
    @classmethod
    def _memory_as_int(cls, value):
        # 前端偶尔会把空串 / null / 非数字塞进来（例如记忆下拉还没加载完），
        # 以前直接 422 弹英文；这里读不成数字就按 0（默认记忆）处理
        return max(0, soft_int(value, 0))


class PairSayIn(BaseModel):
    lane: str = "both"
    content: str = Field(min_length=1, max_length=4000)
    provider: str = ""


# 唤醒同伴要起一轮 Agent，必须回到事件循环里做；工具在 worker 线程执行，
# 所以这里留一个循环引用，由请求进来时捕获。
_LOOP: asyncio.AbstractEventLoop | None = None


def _pair_of(pair_id: int, username: str) -> dict:
    pair = pairs.get_pair(int(pair_id))
    if not pair:
        raise HTTPException(status_code=404, detail="协同会话不存在")
    if pair.get("username") and pair["username"] != username:
        raise HTTPException(status_code=403, detail="无权访问该协同会话")
    return pair


def _lane_sessions(pair: dict) -> dict[str, int]:
    """这个组里所有栏的会话：以前写死 a/b，现在按 chat_lanes 来，A~F 都能跑。"""
    return pairs.lane_sessions(pair)


# 一对模型之间每分钟最多叫醒几次：超了就只把消息记账，不再互相叫。
# 有了「只叫一跳」这一条其实很难撞上，它是防止别的路径再绕回来的保险。
WAKE_PER_MINUTE = 6
# 互相叫醒最多传几跳：A 叫 B、B 叫 A 都是正常协同（双向都要能读能发），
# 但一条链不能无限接力——到第三跳就只记账不叫人，靠下一轮开工自己读。
PEER_WAKE_MAX_DEPTH = 3
_WAKE_LOG: dict[int, list[float]] = {}


def _may_wake(depth: int, is_intel: bool) -> bool:
    """这一跳还允许叫醒对方吗。

    - 用户起的（depth=0）：进展和情报都叫，两边都能开工；
    - 被叫醒的那一轮（depth>=1）：只有**情报**（token / key / 账号这类硬东西）才继续叫，
      普通进展只入库。这样双向都能读能发，又不会「收到」「好的」来回客套到天亮；
    - 到 PEER_WAKE_MAX_DEPTH 就停，剩下的留给下一轮开工时自己读。
    """
    if depth >= PEER_WAKE_MAX_DEPTH:
        return False
    if depth >= 1 and not is_intel:
        return False
    return True


def _wake_allowed(pair_id: int) -> bool:
    now = time.monotonic()
    bucket = [stamp for stamp in _WAKE_LOG.get(int(pair_id), []) if now - stamp < 60.0]
    if len(bucket) >= WAKE_PER_MINUTE:
        _WAKE_LOG[int(pair_id)] = bucket
        return False
    bucket.append(now)
    _WAKE_LOG[int(pair_id)] = bucket
    return True


def _wake_peer(session_id: int, username: str, text: str) -> bool:
    """同伴空闲时叫它起来处理一条协同消息（只跑一轮）。

    双向都通：A 能叫 B，B 也能叫 A，谁都不是只当收件箱。
    防死循环靠三道闸而不是只让一个方向说话：同一句一分钟内只记一条、
    一对模型每分钟最多叫 6 次、叫醒最多传三跳（被叫醒的那一轮只有硬情报才继续往下叫）。
    """
    if _LOOP is None or _LOOP.is_closed():
        return False
    if agent_running(int(session_id)):
        return False
    # 双向都能叫：被叫醒的那一轮只有硬情报才继续叫下一个人（见 _may_wake）
    is_intel = "【同伴情报" in str(text or "") or str(text or "").startswith("[情报]")
    if not _may_wake(peer_depth(), is_intel):
        return False
    # 这一栏自己还没收到过用户任务：叫醒它也不该让它开工，消息已经记账了，等用户来安排
    if not has_user_task(int(session_id)):
        return False
    # 关掉的栏不参与协同：同伴说它的，这一栏只记账不启动
    if not pairs.lane_active(pairs.pair_for_session(int(session_id)), pairs.lane_of_session(int(session_id))):
        return False
    # 被叫醒的这一栏继续用自己选的那个模型，不会因为同伴叫了一声就换成默认模型
    pair = pairs.pair_for_session(int(session_id))
    provider = pairs.lane_model(pair, pairs.lane_of_session(int(session_id)))

    pair_id = int((pair or {}).get("id") or 0)
    if pair_id and not _wake_allowed(pair_id):
        return False
    depth = peer_depth() + 1

    def start() -> None:
        if agent_running(int(session_id)):
            return
        try:
            start_run(
                int(session_id),
                _auto_loop(int(session_id), username, provider, max_rounds=1, peer_depth=depth),
            )
        except Exception:  # 起不来就只留消息，别把发消息这一步也搞挂
            pass

    _LOOP.call_soon_threadsafe(start)
    return True


set_peer_wake_hook(_wake_peer)


@router.post("/pairs")
async def create_pair(payload: PairIn, user=Depends(get_current_user)):
    """建一个组：组里至少一个模型，B 可以留空（单独一组、不对话）。

    组里能放几个模型？建好之后用 POST /pairs/{id}/lanes 一个个加，最多 A~F 六个位。
    """
    global _LOOP
    _LOOP = asyncio.get_running_loop()
    username = user.get("u", "")
    a = (payload.provider_a or "").strip()
    b = (payload.provider_b or "").strip()
    if not a and b:
        a, b = b, ""
    if not a:
        raise HTTPException(status_code=400, detail="至少要给这一组选一个模型")
    ready = {str(item.get("key") or "") for item in ready_providers()}
    lacking = [key for key in (a, b) if key and key not in ready]
    if lacking:
        raise HTTPException(
            status_code=400,
            detail=f"模型还没配好：{'、'.join(lacking)}；先到「API 中心」填密钥并点一次测试",
        )
    group_key = str(payload.group_key or "P").strip().upper()
    if group_key not in pairs.GROUP_KEYS:
        raise HTTPException(status_code=400, detail="组只能是 P / L / M")
    workdir = (payload.workdir or "").strip()
    if workdir:
        from pathlib import Path

        try:
            Path(workdir).expanduser().mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"工作目录不可用：{exc}") from exc
    title = payload.title.strip()[:40] or f"{group_key} 组协同"
    memory_a = max(0, int(payload.memory_a or 0))
    memory_b = max(0, int(payload.memory_b or 0))
    for value in (memory_a, memory_b):
        if value and not memory_spaces.get_space(value, username):
            raise HTTPException(status_code=400, detail=f"记忆空间不存在：{value}")
    pair = pairs.create_pair(
        username, title, a, b, workdir, memory_a, memory_b,
        active_a=bool(payload.active_a), active_b=bool(payload.active_b),
        group_key=group_key, label_a=payload.label_a, label_b=payload.label_b,
    )
    pairs.reset_budget(int(pair["id"]), pairs.DEFAULT_PEER_BUDGET)
    audit(
        username,
        "pair_create",
        f"建立 {group_key} 组：{a}" + (f" + {b}" if b else "") + f"（目录 {workdir or '默认'}）",
    )
    return pairs.get_pair(int(pair["id"])) or pair


@router.get("/pairs")
async def list_pairs(user=Depends(get_current_user)):
    return pairs.list_pairs(user.get("u", ""))


@router.get("/pairs/{pair_id}")
async def get_pair_detail(pair_id: int, user=Depends(get_current_user)):
    """一次把两栏都取回来：各自的会话内容、是否在跑、待确认与选择题，外加协同记录。"""
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    lanes: dict[str, Any] = {}
    lane_list: list[dict[str, Any]] = []
    for item in pairs.lanes(pair):
        slot = item["slot"]
        detail = await get_session(int(item["session_id"]), {"u": username})
        detail["provider"] = item["provider"]
        detail["slot"] = slot
        detail["label"] = pairs.lane_label(pair, slot)
        detail["model_name"] = _model_label(item["provider"])
        detail["active"] = bool(int(item["active"] if item["active"] is not None else 1))
        detail["memory"] = int(item["memory_id"] or 0)
        lanes[slot] = detail
        lane_list.append({
            "slot": slot,
            "label": detail["label"],
            "provider": item["provider"],
            "model_name": detail["model_name"],
            "session_id": int(item["session_id"]),
            "active": detail["active"],
            "memory": detail["memory"],
            "memory_name": _memory_label(item["memory_id"], username),
        })
    return {
        "pair": pair,
        "group": str(pair.get("group_key") or "P").upper(),
        "lanes": lanes,
        "lane_list": lane_list,
        "names": {
            "a": pairs.lane_label(pair, "a"),
            "b": pairs.lane_label(pair, "b"),
        },
        "models": {
            "a": _model_label(pairs.lane_model(pair, "a")),
            "b": _model_label(pairs.lane_model(pair, "b")),
        },
        "notes": pairs.notes(int(pair["id"]), 0, 500),
        "budget": _budget_of(pair),
        "memory": {
            "a": int(pair.get("memory_a") or 0),
            "b": int(pair.get("memory_b") or 0),
            "names": {
                "a": _memory_label(pair.get("memory_a"), username),
                "b": _memory_label(pair.get("memory_b"), username),
                "default": memory_spaces.DEFAULT_NAME,
            },
        },
    }


class LaneIn(BaseModel):
    provider: str = ""
    label: str = ""
    memory: int = 0
    active: bool = True
    slot: str = ""

    @field_validator("memory", mode="before")
    @classmethod
    def _memory_as_int(cls, value):
        return max(0, soft_int(value, 0))


class LanePatchIn(BaseModel):
    label: str | None = None
    provider: str | None = None
    memory: int | None = None
    active: bool | None = None
    # 换组：P / L / M。换了就把这一栏（连同聊天记录）搬到那个组去
    group: str | None = None

    @field_validator("memory", mode="before")
    @classmethod
    def _memory_as_int(cls, value):
        return None if value is None else max(0, soft_int(value, 0))


def _lane_ready(provider: str) -> None:
    ready = {str(item.get("key") or "") for item in ready_providers()}
    if provider and provider not in ready:
        raise HTTPException(
            status_code=400,
            detail=f"模型还没配好：{provider}；先到「API 中心」填密钥并点一次测试",
        )


@router.get("/groups")
async def list_groups(user=Depends(get_current_user)):
    """左轨要的三组概览：每组有哪些模型、在不在跑。

    一个组最多一个 pair：组里第一个模型进来时建组，后面加进来的都挂在同一个 pair 上，
    所以组内消息天然只在这几个模型之间流转。
    """
    username = user.get("u", "")
    existing: dict[str, dict] = {}
    for pair in pairs.list_pairs(username, 100):
        key = str(pair.get("group_key") or "P").upper()
        existing.setdefault(key, pair)
    # 左轨那一行写「具体模型」而不是只写厂商名：同组两个 OpenAI 兼容接口，
    # 只写「OpenAI 兼容大模型」根本分不出谁是谁
    ready_models = {str(item.get("key") or ""): item for item in ready_providers()}
    out = []
    for key in pairs.GROUP_KEYS:
        pair = existing.get(key)
        lanes = []
        if pair:
            for item in pairs.lanes(pair):
                ready = ready_models.get(str(item["provider"] or "")) or {}
                lanes.append({
                    "slot": item["slot"],
                    "label": pairs.lane_label(pair, item["slot"]),
                    "provider": item["provider"],
                    "model_name": str(ready.get("name") or "") or _model_label(item["provider"]),
                    "model_id": str(ready.get("model") or ""),
                    "session_id": int(item["session_id"]),
                    "active": bool(int(item["active"] if item["active"] is not None else 1)),
                    "memory": int(item["memory_id"] or 0),
                    "running": agent_running(int(item["session_id"])),
                })
        out.append({
            "key": key,
            "pair_id": int(pair["id"]) if pair else 0,
            "title": str((pair or {}).get("title") or ""),
            "workdir": str((pair or {}).get("workdir") or ""),
            "lanes": lanes,
        })
    return out


@router.post("/pairs/{pair_id}/lanes")
async def add_pair_lane(pair_id: int, payload: LaneIn, user=Depends(get_current_user)):
    """往这个组里加一个模型：同一个组才能互相交代。"""
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    provider = (payload.provider or "").strip()
    if not provider:
        raise HTTPException(status_code=400, detail="先选一个模型")
    _lane_ready(provider)
    memory_id = max(0, int(payload.memory or 0))
    if memory_id and not memory_spaces.get_space(memory_id, username):
        raise HTTPException(status_code=400, detail=f"记忆空间不存在：{memory_id}")
    try:
        item = pairs.add_lane(
            int(pair["id"]), provider,
            label=payload.label, memory_id=memory_id, active=bool(payload.active), slot=payload.slot,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit(
        username, "pair_lane_add",
        f"{str(pair.get('group_key') or 'P').upper()} 组加入 {pairs.lane_label(pair, item['slot'])}"
        f"（{_model_label(provider)}）",
    )
    fresh = pairs.get_pair(int(pair["id"])) or pair
    return {"ok": True, "lane": item, "pair": fresh, "lanes": pairs.lanes(fresh)}


@router.patch("/pairs/{pair_id}/lanes/{slot}")
async def patch_pair_lane(
    pair_id: int, slot: str, payload: LanePatchIn, user=Depends(get_current_user)
):
    """改这一栏：名字、模型、记忆、开关，或者换到别的组。"""
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    item = pairs.lane(pair, slot)
    if not item:
        raise HTTPException(status_code=404, detail="这一栏不存在")
    provider = payload.provider.strip() if payload.provider is not None else None
    if provider:
        _lane_ready(provider)
    memory = payload.memory
    if memory is not None and int(memory) and not memory_spaces.get_space(int(memory), username):
        raise HTTPException(status_code=400, detail=f"记忆空间不存在：{memory}")
    updated = pairs.set_lane(
        int(pair["id"]), item["slot"],
        label=payload.label, provider=provider, memory=memory, active=payload.active,
    )
    moved = None
    target_pair_id = 0
    if payload.group is not None:
        key = str(payload.group or "").strip().upper()
        if key not in pairs.GROUP_KEYS:
            raise HTTPException(status_code=400, detail="组只能是 P / L / M")
        if key != str(pair.get("group_key") or "P").upper():
            target = next(
                (p for p in pairs.list_pairs(username, 100)
                 if str(p.get("group_key") or "P").upper() == key and int(p["id"]) != int(pair["id"])),
                None,
            )
            if not target:
                # 这个组还没有模型：先建一个空的组容器，再把这一栏搬进去
                target = pairs.create_pair(
                    username, f"{key} 组协同", "", "", str(pair.get("workdir") or ""),
                    active_a=False, active_b=False, group_key=key,
                )
            try:
                moved = pairs.move_lane(int(pair["id"]), item["slot"], int(target["id"]))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            target_pair_id = int(target["id"])
    if payload.label is not None or provider or memory is not None or payload.active is not None:
        audit(
            username, "pair_lane", f"协同 #{pair_id}：{item['slot'].upper()} 栏更新"
            + (f"，名字改为「{payload.label}」" if payload.label else "")
        )
    result: dict[str, Any] = {
        "ok": True,
        "lane": moved or updated,
        "pair": pairs.get_pair(int(pair["id"])) or pair,
    }
    if payload.group is not None:
        result["group"] = str(payload.group).upper()
        result["pair_id"] = target_pair_id or int(pair["id"])
        result["moved"] = bool(moved)
    return result


@router.delete("/pairs/{pair_id}/lanes/{slot}")
async def delete_pair_lane(pair_id: int, slot: str, user=Depends(get_current_user)):
    """把一个模型移出组：它的会话和消息一起删，组里其它栏不受影响。"""
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    item = pairs.lane(pair, slot)
    if not item:
        raise HTTPException(status_code=404, detail="这一栏不存在")
    session_id = pairs.remove_lane(int(pair["id"]), item["slot"])
    run = _RUNS.pop(int(session_id), None)
    if run and run.task and not run.task.done():
        run.task.cancel()
    cancel_agent(int(session_id), "这一栏已移出组")
    with db() as conn:
        conn.execute("DELETE FROM chat_messages WHERE session_id=?", (int(session_id),))
        conn.execute("DELETE FROM chat_sessions WHERE id=?", (int(session_id),))
    shared.reset(int(session_id))
    forget_session_findings(int(session_id))
    audit(
        username, "pair_lane_remove",
        f"{str(pair.get('group_key') or 'P').upper()} 组移出 {pairs.lane_label(pair, item['slot'])}",
    )
    return {"ok": True, "session_id": int(session_id)}


def _memory_label(space_id, username: str) -> str:
    space = memory_spaces.get_space(int(space_id or 0), username)
    return str((space or {}).get("name") or memory_spaces.DEFAULT_NAME)


def _model_label(key: str) -> str:
    value = str(key or "").strip()
    if not value:
        return ""
    with db() as conn:
        row = conn.execute("SELECT name FROM connectors WHERE key=?", (value,)).fetchone()
    return str(row["name"] or value) if row else value


class PairPatchIn(BaseModel):
    workdir: str | None = None
    provider_a: str | None = None
    provider_b: str | None = None
    # 记忆空间：0 或 None 都表示「跟随默认记忆」
    memory_a: int | None = None
    memory_b: int | None = None
    # 单栏开关：关掉一栏，另一栏照跑，两边互不打扰
    active_a: bool | None = None
    active_b: bool | None = None

    @field_validator("memory_a", "memory_b", mode="before")
    @classmethod
    def _memory_as_int(cls, value):
        return None if value is None else max(0, soft_int(value, 0))


@router.patch("/pairs/{pair_id}")
async def patch_pair(pair_id: int, payload: PairPatchIn, user=Depends(get_current_user)):
    """改共享目录，或者换某一栏的模型：下一轮就按新配置跑。"""
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    updated = pair
    if payload.provider_a is not None or payload.provider_b is not None:
        ready = {str(item.get("key") or "") for item in ready_providers()}
        chosen = {
            "a": (payload.provider_a or "").strip(),
            "b": (payload.provider_b or "").strip(),
        }
        lacking = [key for key, value in chosen.items() if value and value not in ready]
        if lacking:
            raise HTTPException(
                status_code=400,
                detail=f"模型还没配好：{'、'.join(lacking)}；先到「API 中心」填密钥并点一次测试",
            )
        updated = pairs.set_models(
            int(pair["id"]),
            model_a=chosen["a"] or None,
            model_b=chosen["b"] or None,
        ) or pair
        changed = "、".join(
            f"{key.upper()} 栏 → {value}" for key, value in chosen.items() if value
        )
        if changed:
            audit(username, "pair_model", f"协同 #{pair_id} 换模型：{changed}")
    if payload.workdir is not None:
        try:
            updated = pairs.set_workdir(int(pair["id"]), payload.workdir) or updated
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"工作目录不可用：{exc}") from exc
        audit(username, "pair_workdir", f"协同 #{pair_id} 共享目录改为 {payload.workdir or '默认'}")
    if payload.memory_a is not None or payload.memory_b is not None:
        for value in (payload.memory_a, payload.memory_b):
            if value and not memory_spaces.get_space(int(value), username):
                raise HTTPException(status_code=400, detail=f"记忆空间不存在：{value}")
        updated = pairs.set_memories(
            int(pair["id"]),
            memory_a=payload.memory_a,
            memory_b=payload.memory_b,
        ) or updated
        names = []
        for lane, value in (("a", payload.memory_a), ("b", payload.memory_b)):
            if value is not None:
                space = memory_spaces.get_space(int(value), username)
                names.append(f"{lane.upper()} 栏 → {(space or {}).get('name') or '默认记忆'}")
        if names:
            audit(username, "pair_memory", f"协同 #{pair_id} 换记忆：{'、'.join(names)}")
    if payload.active_a is not None or payload.active_b is not None:
        updated = pairs.set_active(
            int(pair["id"]),
            active_a=payload.active_a,
            active_b=payload.active_b,
        ) or updated
        changed = []
        for lane, value in (("a", payload.active_a), ("b", payload.active_b)):
            if value is not None:
                changed.append(f"{lane.upper()} 栏 {'开启' if value else '关闭'}")
        if changed:
            audit(username, "pair_active", f"协同 #{pair_id}：{'、'.join(changed)}")
    return updated or pair


@router.delete("/pairs/{pair_id}/notes")
async def clear_pair_notes(pair_id: int, user=Depends(get_current_user)):
    """清空中间那条协同记录：两栏自己的对话不受影响，只把互发的消息清掉。"""
    pair = _pair_of(pair_id, user.get("u", ""))
    with db() as conn:
        cleared = conn.execute(
            "DELETE FROM chat_peer_notes WHERE pair_id=?", (int(pair["id"]),)
        ).rowcount
        conn.execute("UPDATE chat_pairs SET updated_at=? WHERE id=?", (now_iso(), int(pair["id"])))
    audit(user.get("u", ""), "pair_clear_notes", f"清空协同 #{pair_id} 的协同记录（{int(cleared or 0)} 条）")
    return {"ok": True, "cleared": int(cleared or 0)}


@router.get("/pairs/{pair_id}/notes")
async def pair_notes(pair_id: int, after: int = 0, user=Depends(get_current_user)):
    """协同记录的增量拉取：前端每隔一两秒取一次，比另开一条 SSE 省事。"""
    pair = _pair_of(pair_id, user.get("u", ""))
    items = pairs.notes(int(pair["id"]), int(after), 300)
    return {
        "notes": items,
        "last": int(items[-1]["id"]) if items else int(after),
        "budget": _budget_of(pair),
        # 每一栏各自在测哪个域名：只有自己栏的，不串组
        "domains": {
            slot: current_domain(int(session_id))
            for slot, session_id in _lane_sessions(pair).items()
        },
        "domain_list": {
            slot: domains_of(int(session_id))
            for slot, session_id in _lane_sessions(pair).items()
        },
        "running": {
            slot: agent_running(int(session_id)) for slot, session_id in _lane_sessions(pair).items()
        },
    }


@router.post("/pairs/{pair_id}/say")
async def pair_say(pair_id: int, payload: PairSayIn, user=Depends(get_current_user)):
    """把一句话同时（或单独）下发给左右两栏，各自起一轮。"""
    global _LOOP
    _LOOP = asyncio.get_running_loop()
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    lane = (payload.lane or "both").strip().lower()
    sessions = _lane_sessions(pair)
    if lane not in ("both", "") and lane not in sessions:
        raise HTTPException(status_code=400, detail="这一栏不在组里，刷新一下再试")
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="消息不能为空")

    # 关掉的栏不接活：全组下发时自动跳过，单发时直接说清是哪一栏没开
    if lane in ("both", ""):
        targets = pairs.active_lanes(pair)
        if not targets:
            raise HTTPException(status_code=400, detail="组里没有开着的栏，先打开一栏再下发")
    else:
        if not pairs.lane_active(pair, lane):
            raise HTTPException(
                status_code=400,
                detail=f"{pairs.lane_label(pair, lane)}已关闭，打开后才能下发",
            )
        targets = [lane]
    # 用户每次下发任务，重置互相唤醒的额度：一轮任务内够分工与汇合，又不会无限接龙
    pairs.reset_budget(int(pair["id"]), pairs.DEFAULT_PEER_BUDGET)
    pairs.touch(int(pair["id"]))

    ts = now_iso()
    started: dict[str, int] = {}
    for item in targets:
        session_id = sessions[item]
        # 这句话点了名的目标先落到这一栏头上：栏头「当前测试」立刻有值，别的栏不受影响
        declare_targets(int(session_id), content)
        # 这一栏用哪个模型：界面上选过就按选的那个跑，没选才退回默认
        provider = pairs.lane_model(pair, item) or (payload.provider or "")
        with db() as conn:
            conn.execute(
                "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
                (session_id, "user", content, ts),
            )
            conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (ts, session_id))
        clear_auto_stop(session_id)
        # 栏里的选择题：用户这句话就是答案
        for choice in pending_choices(session_id):
            decide_choice(int(choice["id"]), content)
        # 栏里挂着待确认的敏感操作：回「确认 / 取消」直接生效，和其他会话一致
        pending = pending_actions(session_id)
        if pending:
            latest = get_action(int(pending[-1]["id"])) or {}
            if _is_affirmative(content):
                start_run(session_id, _decide_events(latest, True, provider, username))
                started[item] = session_id
                continue
            if any(hint in content.lower() for hint in NEGATIVE_HINTS) and len(content) <= 12:
                start_run(session_id, _decide_events(latest, False, provider, username))
                started[item] = session_id
                continue
        start_run(session_id, _auto_loop(session_id, username, provider))
        started[item] = session_id
    audit(username, "pair_say", f"双模型协同下发（{'左右同时' if lane == 'both' else lane.upper() + ' 栏'}）：{content[:40]}")
    return {"ok": True, "sessions": started, "pair": pair}


@router.post("/pairs/{pair_id}/stop")
async def pair_stop(pair_id: int, lane: str = "", user=Depends(get_current_user)):
    """停止这一组：给了 lane 就只停那一栏，不给就两栏一起停。"""
    pair = _pair_of(pair_id, user.get("u", ""))
    wanted = (lane or "").strip().lower()
    sessions = _lane_sessions(pair)
    if wanted and wanted not in sessions:
        raise HTTPException(status_code=400, detail="这一栏不在组里，留空表示全组都停")
    stopped: dict[str, bool] = {}
    for item, session_id in sessions.items():
        if wanted and item != wanted:
            continue
        mark_auto_stop(session_id, "用户停了这一栏")
        hit = cancel_agent(session_id, "协同会话被停止")
        run = _RUNS.get(int(session_id))
        if run and run.task and not run.task.done():
            run.task.cancel()
            hit = True
        stopped[item] = bool(hit)
    return {"ok": True, "stopped": stopped}


@router.post("/stop-all")
async def stop_all(user=Depends(get_current_user)):
    """「全部停止」就是真的全部：这个人名下所有在跑的会话，跨组、含单模型会话。

    以前顶栏那个按钮只停了当前这一组，L 组还在后台跑，用户点完看见它还在动，
    自然觉得「全部停止没什么用」。
    """
    username = user.get("u", "")
    with db() as conn:
        mine = {
            int(row[0])
            for row in conn.execute("SELECT id FROM chat_sessions WHERE username=?", (username,))
        }
    stopped: dict[str, bool] = {}
    for session_id in list(_RUNS.keys()):
        if session_id not in mine:
            continue
        mark_auto_stop(session_id, "用户点了全部停止")
        hit = cancel_agent(session_id, "全部停止")
        run = _RUNS.get(int(session_id))
        if run and run.task and not run.task.done():
            run.task.cancel()
            hit = True
        stopped[str(session_id)] = bool(hit)
    audit(username, "pair_stop_all", f"全部停止：{len(stopped)} 个会话")
    return {"ok": True, "stopped": stopped}


@router.delete("/pairs/{pair_id}")
async def delete_pair(pair_id: int, user=Depends(get_current_user)):
    username = user.get("u", "")
    pair = _pair_of(pair_id, username)
    session_ids = list(_lane_sessions(pair).values())
    for session_id in session_ids:
        run = _RUNS.pop(int(session_id), None)
        if run and run.task and not run.task.done():
            run.task.cancel()
        cancel_agent(int(session_id), "协同会话已删除")
    with db() as conn:
        for session_id in session_ids:
            conn.execute("DELETE FROM chat_messages WHERE session_id=?", (int(session_id),))
            conn.execute("DELETE FROM chat_sessions WHERE id=?", (int(session_id),))
            _purge_session_side_rows(conn, int(session_id))
    pairs.delete_pair(int(pair["id"]))
    # 唤醒节流按组记：组没了就把这一组的计数一起丢掉，别留着占内存
    _WAKE_LOG.pop(int(pair["id"]), None)
    for session_id in session_ids:
        shared.reset(int(session_id))
        forget_session_findings(int(session_id))
    audit(username, "pair_delete", f"删除双模型协同 #{pair_id}")
    return {"ok": True}
