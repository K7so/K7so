"""受控记忆写入的回归测试：只写记忆目录内的 .md/.txt，默认追加，越界与平台说明一律拒绝。

用法：
    python tests/test_memory_write.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-memwrite-")
os.environ["MONO_DATA_DIR"] = TMP
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, set_settings  # noqa: E402
import mono.engine.agent as agent  # noqa: E402
from mono.engine import workspace  # noqa: E402
from mono.api import settings as settings_api  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def main() -> int:
    init_db()
    root = Path(TMP)
    memory = root / "memory"
    work = root / "workspace"
    memory.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    # 平台自带的目录说明（_is_platform_readme 靠开头这句认它）
    (memory / "README.md").write_text("# 用户级记忆目录\n\n本文件只是目录说明。\n", encoding="utf-8")
    (memory / "MEMORY.md").write_text("# 偏好\n- 报告用 Markdown\n", encoding="utf-8")
    set_settings({"memory_path": str(memory), "work_dir": str(work), "memory_write": "true"})

    # ---- 工具规格与注册 ----
    specs = {item["function"]["name"]: item["function"] for item in agent.TOOL_SPECS}
    spec = specs.get("write_memory") or {}
    desc = spec.get("description", "")
    params = (spec.get("parameters") or {}).get("properties") or {}
    check("工具规格里有 write_memory", bool(spec), str(list(specs))[:120])
    check("描述写明受控写入与限制", "受控写入" in desc and "append" in desc and "replace" in desc and ".md" in desc, desc[:120])
    check("参数有 path/content/mode", all(k in params for k in ("path", "content", "mode")), str(list(params)))
    check("已注册到调度表", "write_memory" in agent._HANDLERS)
    check("有活动与完成提示", "write_memory" in agent.ACTIVITY_HINTS and "write_memory" in agent.PROGRESS_DONE)
    check("提问轮不允许写记忆", "write_memory" not in agent.QUESTION_TOOL_NAMES)
    check("不参与并发写", "write_memory" not in agent.PARALLEL_SAFE_TOOLS)
    check("摘要能翻译成人话", "写回记忆文件" in agent.action_summary("write_memory", {"path": "MEMORY.md", "content": "x"}))

    # ---- 正常写入：新建 + 默认追加 ----
    created = agent._tool_write_memory({"path": "notes/偏好.md", "content": "# 偏好\n- 称呼我老王"}, "admin")
    target = memory / "notes" / "偏好.md"
    check("默认追加可新建文件", created.get("ok") is True and target.exists() and created.get("created") is True, str(created)[:160])
    check("默认模式就是 append", created.get("mode") == "append", str(created)[:120])
    check("新建内容可读回", "称呼我老王" in agent._tool_read_memory({"only": "notes/偏好.md"}, "admin").get("content", ""))

    appended = agent._tool_write_memory({"path": "notes/偏好.md", "content": "- 报告用表格"}, "admin")
    text = target.read_text(encoding="utf-8")
    check("追加不破坏已有内容", appended.get("ok") is True and "称呼我老王" in text and "报告用表格" in text, text[:160])
    check("写回后记忆缓存已失效", "报告用表格" in agent._tool_read_memory({"only": "notes/偏好.md"}, "admin").get("content", ""))
    check("写回落在记忆目录而不是工作目录", not any(work.rglob("*")) and (memory / "notes" / "偏好.md").exists())

    # ---- 覆盖：必须显式 replace，且旧内容有备份 ----
    replaced = agent._tool_write_memory({"path": "notes/偏好.md", "content": "整篇重写后的内容", "mode": "replace"}, "admin")
    text = target.read_text(encoding="utf-8")
    backups = list(workspace.MEMORY_BACKUP_DIR.glob("*偏好.md")) if workspace.MEMORY_BACKUP_DIR.exists() else []
    check("replace 覆盖整篇", replaced.get("ok") is True and text.strip() == "整篇重写后的内容" and "称呼我老王" not in text, text[:120])
    check("覆盖前自动备份旧内容", bool(replaced.get("backup")) and any("称呼我老王" in b.read_text(encoding="utf-8") for b in backups), str(backups))
    check("备份放在记忆目录之外", workspace.MEMORY_BACKUP_DIR.exists() and memory.resolve() not in workspace.MEMORY_BACKUP_DIR.resolve().parents and workspace.MEMORY_BACKUP_DIR.resolve() != memory.resolve())

    # ---- 越界与非法目标一律拒绝 ----
    absolute = agent._tool_write_memory({"path": str(memory / "abs.md"), "content": "x"}, "admin")
    check("绝对路径被拒", absolute.get("ok") is False and "相对路径" in str(absolute.get("error")), str(absolute)[:160])
    traversal = agent._tool_write_memory({"path": "../evil.md", "content": "x"}, "admin")
    check(".. 越界被拒", traversal.get("ok") is False and "超出" in str(traversal.get("error")), str(traversal)[:160])
    deep_traversal = agent._tool_write_memory({"path": "notes/../../evil.md", "content": "x"}, "admin")
    check("多级 .. 越界被拒", deep_traversal.get("ok") is False and not (root / "evil.md").exists(), str(deep_traversal)[:160])
    for bad_name in ("evil.py", "doc.docx", "data.json", "run.sh", "x.exe"):
        bad = agent._tool_write_memory({"path": bad_name, "content": "x"}, "admin")
        check(f"非文本后缀被拒 {bad_name}", bad.get("ok") is False and "文本文件" in str(bad.get("error")), str(bad)[:140])
    hidden = agent._tool_write_memory({"path": ".env.md", "content": "x"}, "admin")
    check("隐藏文件被拒", hidden.get("ok") is False and "隐藏" in str(hidden.get("error")), str(hidden)[:140])
    hidden_dir = agent._tool_write_memory({"path": ".git/x.md", "content": "x"}, "admin")
    check("隐藏目录被拒", hidden_dir.get("ok") is False, str(hidden_dir)[:140])
    cache_dir = agent._tool_write_memory({"path": "__pycache__/x.md", "content": "x"}, "admin")
    check("缓存目录被拒", cache_dir.get("ok") is False, str(cache_dir)[:140])
    readme = agent._tool_write_memory({"path": "README.md", "content": "改掉说明"}, "admin")
    check("平台说明 README.md 不能改写", readme.get("ok") is False and "目录说明" in str(readme.get("error")), str(readme)[:140])
    check("平台说明原样保留", "用户级记忆目录" in (memory / "README.md").read_text(encoding="utf-8"))
    empty = agent._tool_write_memory({"path": "empty.md", "content": "   "}, "admin")
    check("空内容被拒", empty.get("ok") is False and "不能为空" in str(empty.get("error")), str(empty)[:140])
    no_path = agent._tool_write_memory({"path": "", "content": "x"}, "admin")
    check("空路径被拒", no_path.get("ok") is False, str(no_path)[:140])
    bad_mode = agent._tool_write_memory({"path": "m.md", "content": "x", "mode": "delete"}, "admin")
    check("非法 mode 被拒", bad_mode.get("ok") is False and "mode" in str(bad_mode.get("error")), str(bad_mode)[:140])
    colon = agent._tool_write_memory({"path": "C:evil.md", "content": "x"}, "admin")
    check("带盘符冒号的路径被拒", colon.get("ok") is False, str(colon)[:140])
    huge = agent._tool_write_memory({"path": "huge.md", "content": "x" * (workspace.MEMORY_WRITE_MAX_CHARS + 1)}, "admin")
    check("单次超长被拒", huge.get("ok") is False and "上限" in str(huge.get("error")), str(huge)[:140])

    # ---- write_file 仍然碰不到记忆目录 ----
    denied = agent._tool_write_file({"path": str(memory / "MEMORY.md"), "content": "篡改"}, "admin")
    check("write_file 仍不能改记忆目录", denied.get("ok") is False, str(denied)[:140])

    # ---- 开关：设置页关掉后直接拒绝 ----
    set_settings({"memory_write": "false"})
    off = agent._tool_write_memory({"path": "off.md", "content": "x"}, "admin")
    check("关闭记忆写入后拒绝", off.get("ok") is False and "关闭" in str(off.get("error")), str(off)[:140])
    check("关闭时不会落盘", not (memory / "off.md").exists())
    set_settings({"memory_write": "true"})
    on = agent._tool_write_memory({"path": "on.md", "content": "重新开启后可写"}, "admin")
    check("重新开启后可写", on.get("ok") is True and (memory / "on.md").exists(), str(on)[:140])

    # ---- 审计 ----
    with db() as conn:
        rows = conn.execute("SELECT action, detail FROM audit_logs WHERE action='memory_write'").fetchall()
    check("写回记忆留有审计记录", len(rows) >= 1 and any("on.md" in str(r["detail"]) for r in rows), str(len(rows)))

    # ---- 按会话记忆空间解析：只写进这一栏自己的记忆目录 ----
    space = root / "space_b"
    space.mkdir(parents=True, exist_ok=True)
    original = workspace.memory_path
    workspace.memory_path = lambda session_id=None: space  # type: ignore[assignment]
    try:
        lane = agent._tool_write_memory({"path": "lane.md", "content": "右栏专属经验"}, "admin")
    finally:
        workspace.memory_path = original  # type: ignore[assignment]
    check("按会话记忆空间写入", lane.get("ok") is True and (space / "lane.md").exists() and not (memory / "lane.md").exists(), str(lane)[:140])

    # ---- 记忆目录配成单个文件时只能写它本身 ----
    single = root / "single" / "ONLY.md"
    single.parent.mkdir(parents=True, exist_ok=True)
    single.write_text("# 单文件记忆\n", encoding="utf-8")
    set_settings({"memory_path": str(single)})
    ok_single = agent._tool_write_memory({"path": "ONLY.md", "content": "- 新条目"}, "admin")
    check("单文件模式可写该文件", ok_single.get("ok") is True and "新条目" in single.read_text(encoding="utf-8"), str(ok_single)[:140])
    other_single = agent._tool_write_memory({"path": "other.md", "content": "x"}, "admin")
    check("单文件模式不能写别的文件", other_single.get("ok") is False, str(other_single)[:140])
    nested_single = agent._tool_write_memory({"path": "sub/ONLY.md", "content": "x"}, "admin")
    check("单文件模式不能写子路径", nested_single.get("ok") is False, str(nested_single)[:140])
    set_settings({"memory_path": str(memory)})

    # ---- 记忆写回指令不会被当成渗透任务 ----
    from mono.engine import intent as intent_engine

    save_prompt = "再往记忆文件 notes/e2e_pref.md 追加一条偏好：测试报告要包含复现步骤。用 write_memory 追加，写完说一句即可。"
    save_plan = intent_engine.classify(save_prompt)
    check("写回记忆指令判成记笔记", save_plan.get("kind") == "chat" and save_plan.get("chat_only") is True, str(save_plan)[:200])
    check("写回记忆指令不触发自动继续", "写回记忆" in str(save_plan.get("reason")))
    pref_plan = intent_engine.classify("请记住一条长期偏好：以后所有报告统一用 Markdown 表格输出，称呼用户为老王。")
    check("记住偏好判成记笔记", pref_plan.get("chat_only") is True, str(pref_plan)[:200])
    still_sweep = intent_engine.classify("记住这个目标 https://t.example 然后帮我测一下安全性")
    check("带目标的测试指令不受影响", still_sweep.get("kind") in ("sweep", "focus") and not still_sweep.get("chat_only"), str(still_sweep)[:200])

    # ---- 设置接口与前端开关 ----
    check("设置白名单含 memory_write", "memory_write" in settings_api.ALLOWED and "memory_write" in settings_api.BOOL_KEYS)
    check("设置入参有 memory_write", "memory_write" in settings_api.SettingsIn.model_fields)
    index = (ROOT / "mono/static/index.html").read_text(encoding="utf-8")
    app_js = (ROOT / "mono/static/app.js").read_text(encoding="utf-8")
    check("设置页有记忆写入开关", 'id="s-memory-write"' in index and "允许 AI 写回记忆" in index)
    check("前端加载与保存该开关", 'settings.memory_write !== false' in app_js and "memory_write: $(\"#s-memory-write\").checked" in app_js)

    # ---- 提示词与目录上下文 ----
    prompt = agent.SYSTEM_PROMPT
    check("主提示写明 write_memory 受控写回", "write_memory 受控写回" in prompt and "默认追加（mode=append）不破坏已有内容" in prompt)
    check("主提示教什么时候写回", "学到的长期经验要写回" in prompt and "临时进度、一次性结果、大段原文不要写进记忆" in prompt)
    check("主提示把写回列为日常直接操作", "写回记忆" in prompt)
    ctx = agent._workspace_context()
    check("目录上下文说明写回方式", "写回方式：write_memory" in ctx and "默认追加、不破坏已有内容" in ctx, ctx[:200])
    check("write_file 描述指向 write_memory", "write_memory" in specs.get("write_file", {}).get("description", ""))
    pairs_src = (ROOT / "mono/engine/pairs.py").read_text(encoding="utf-8")
    check("双栏提示说明只写自己的记忆空间", pairs_src.count("它只会落进你自己的记忆空间") >= 2)

    failed = [item for item in RESULTS if not item[1]]
    print()
    print("=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
