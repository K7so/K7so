"""协同组之间的隔离：给 P 组下发任务，L 组不能跟着动。

这条 bug 的表现是「P 组的模型一开始干活，L 组同名的 1 号也跟着亮/跟着跑」。
根因有两层：
1. 左轨里每个组都有一份 a/b 栏，前端按 `[data-lane-tab="a"]` 取元素时只取到
   排在最前面的 P 组（`querySelector` 只返回第一个），于是 L 组的 a 跑起来亮的是
   P 组的 a，P 组的 a 停下也停在别人身上；
2. 空组（还没有 pair）的 tab 点下去只改高亮、不换组，接着发的任务会落到上一组。

后端本身按 pair_id 隔离，这里一并守住：下发只起本组的会话、组间不通信、
删栏时把这一栏的协同记录一起清掉。

用法：
    python tests/test_duo_isolation.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-duo-iso-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "duo-iso-pass"
sys.path.insert(0, str(ROOT))

from mono.api import chat as chat_api  # noqa: E402
from mono.db import db, init_db, now_iso  # noqa: E402
from mono.engine import pairs  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


init_db()
WS = Path(TMP) / "shared"

# ---------------- 一、两个组各一个同名栏 ----------------

p_pair = pairs.create_pair("admin", "P 组", "deepseek", "", str(WS), group_key="P")
l_pair = pairs.create_pair("admin", "L 组", "openai", "", str(WS), group_key="L")
sid_p = int(pairs.lane(p_pair, "a")["session_id"])
sid_l = int(pairs.lane(l_pair, "a")["session_id"])
check("两组各建一条会话", sid_p > 0 and sid_l > 0 and sid_p != sid_l)
check("两条会话挂在各自的组下", pairs.pair_for_session(sid_p)["id"] == p_pair["id"]
      and pairs.pair_for_session(sid_l)["id"] == l_pair["id"])
check("栏位同名但会话不同", pairs.lane_of_session(sid_p) == "a" == pairs.lane_of_session(sid_l))

# ---------------- 二、下发只起本组的会话 ----------------

recorded: list[int] = []
real_start, real_loop = chat_api.start_run, chat_api._auto_loop
chat_api._auto_loop = lambda sid, name, provider: iter(())
chat_api.start_run = lambda sid, events: recorded.append(int(sid)) or None
try:
    asyncio.run(chat_api.pair_say(int(p_pair["id"]), chat_api.PairSayIn(lane="a", content="只发给 P 组的 1"), {"u": "admin"}))
finally:
    chat_api.start_run, chat_api._auto_loop = real_start, real_loop

check("P 组下发只起了 P 组那一条", recorded == [sid_p], str(recorded))
check("L 组的会话没被起一轮", sid_l not in recorded)

with db() as conn:
    hit_p = conn.execute("SELECT COUNT(*) AS n FROM chat_messages WHERE session_id=?", (sid_p,)).fetchone()["n"]
    hit_l = conn.execute("SELECT COUNT(*) AS n FROM chat_messages WHERE session_id=?", (sid_l,)).fetchone()["n"]
check("任务只落在 P 组的对话里", int(hit_p) == 1 and int(hit_l) == 0, f"P={hit_p} L={hit_l}")

# ---------------- 二·B、栏头的「当前测试域名」各记各的 ----------------

from mono.engine import agent as agent_engine  # noqa: E402
from mono.engine.agent import _TOOL_SESSION  # noqa: E402

try:
    chat_api._auto_loop = lambda sid, name, provider: iter(())
    chat_api.start_run = lambda sid, events: None
    asyncio.run(chat_api.pair_say(
        int(p_pair["id"]), chat_api.PairSayIn(lane="a", content="测试 https://p.example.com/login"), {"u": "admin"},
    ))
finally:
    chat_api.start_run, chat_api._auto_loop = real_start, real_loop

check("任务里点名的域名记在 P 栏", agent_engine.current_domain(sid_p) == "p.example.com",
      agent_engine.current_domain(sid_p))
check("L 栏不会被写上 P 的域名", agent_engine.current_domain(sid_l) == "", agent_engine.current_domain(sid_l))
check("域名清单也按栏分开", "p.example.com" in agent_engine.domains_of(sid_p)
      and agent_engine.domains_of(sid_l) == [])

# 真实发包后往后追加，栏头跟着切到「正在打的那个」
_TOOL_SESSION.set(sid_p)
try:
    agent_engine._note_domain("https://api.p.example.com/v1/users")
finally:
    _TOOL_SESSION.set(0)
check("发包后当前域名换成正在打的那个", agent_engine.current_domain(sid_p) == "api.p.example.com",
      agent_engine.current_domain(sid_p))

# ---------------- 三、组间不通信 ----------------

p_view = pairs.peers(p_pair, "a")
check("P 组看不到 L 组的模型", all(int(item["session_id"]) != sid_l for item in p_view), str(p_view))
try:
    pairs.add_note(p_pair, "a", "这句不能出现在 L 组")
    blocked = False
except ValueError:
    blocked = True
p_notes = [note for note in pairs.notes(int(p_pair["id"])) if note["content"].startswith("这句")]
check("只有一个模型的组发不出协同消息", blocked and not p_notes)

# 两组之间即使同名栏，取到的同伴也只在本组
with db() as conn:
    conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (now_iso(), sid_l))
l_after = pairs.get_pair(int(l_pair["id"]))
check("P 组的下发不改变 L 组的更新时间", l_after["updated_at"] == l_pair["updated_at"])

# ---------------- 四、C~F 不借 A/B 的模型 ----------------

multi = pairs.create_pair("admin", "多栏", "deepseek", "openai", str(WS), group_key="M")
pairs.add_lane(int(multi["id"]), "qwen", label="模型C")
check("A 栏用自己的模型", pairs.lane_model(multi, "a") == "deepseek")
check("B 栏用自己的模型", pairs.lane_model(multi, "b") == "openai")
check("C 栏不会拿到 B 的模型", pairs.lane_model(multi, "c") == "qwen", pairs.lane_model(multi, "c"))
check("没有配置的 D 栏是空的，不借人", pairs.lane_model(multi, "d") == "")

# ---------------- 五、删栏把这一栏的协同记录一起清掉 ----------------

note = pairs.add_note(multi, "a", "这条记录指向 B 栏")
check("先有一条协同记录", bool(note.get("id")))
removed = pairs.remove_lane(int(multi["id"]), "b")
check("移出 B 栏拿到会话 id", removed > 0)
with db() as conn:
    left = conn.execute(
        "SELECT COUNT(*) AS n FROM chat_peer_notes WHERE pair_id=? AND (from_session=? OR to_session=?)",
        (int(multi["id"]), removed, removed),
    ).fetchone()["n"]
check("移出后不再留指向已删会话的记录", int(left) == 0, str(left))

# ---------------- 六、改名把会话标题一起改 ----------------

pairs.set_lane(int(multi["id"]), "a", label="打点手")
sid_multi_a = int(pairs.lane(pairs.get_pair(int(multi["id"])), "a")["session_id"])
with db() as conn:
    title = conn.execute("SELECT title FROM chat_sessions WHERE id=?", (sid_multi_a,)).fetchone()["title"]
check("改名后会话标题跟着变", "打点手" in str(title), str(title))

# ---------------- 七、界面：状态只认自己那一组 ----------------

js = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
css = (ROOT / "mono/static/style.css").read_text(encoding="utf-8")
html = (ROOT / "mono/static/index.html").read_text(encoding="utf-8")
api_src = (ROOT / "mono/api/chat.py").read_text(encoding="utf-8")

check("有按组取 tab 的辅助函数", "function duoTabEl(" in js and "Number(tab.dataset.pair || 0) === want" in js)
check("栏头状态不再用全局 querySelector", 'document.querySelector(`[data-lane-tab="${key}"]`)' not in js)
check("切栏只亮当前组的 tab", "tab.dataset.laneTab === want && Number(tab.dataset.pair || 0) === pairId" in js)
check("非当前组不读当前组的栏数据", "const lane = current ? (DUO.lanes[item.slot] || {}) : {};" in js)
check("换组时丢掉上一组的栏", "DUO.lanes = {};" in js and "old.ctrl.abort()" in js)
check("空组的 tab 不会假切换", "组还没有模型" in js)
check("下发前确认栏属于当前组", "keys = keys.filter((key) => liveKeys.includes(key));" in js)
check("换组清掉上一组的草稿", "if (draft) draft.value = \"\";" in js and "if (bothDraft) bothDraft.value = \"\";" in js)
check("旧组的事件流写不进新组", "if (owner && DUO.lanes[key] !== owner) return;" in js)
check("换组先擦掉舞台上的旧对话", "stream.innerHTML = \"\";" in js and "chip.classList.remove(\"on\")" in js)
check("域名按栏写回，不广播", "duoRenderDomain(key, data.domains[key])" in js)
check("栏头有独立的域名位", "function duoRenderDomain(" in js and 'class="duo-domain"' in (ROOT / "mono/static/index.html").read_text(encoding="utf-8"))
check("只有当前查看的那一栏整块亮", ".duo-tab-row.run:not(.active)" in css and ".duo-tab-row.active" in css)
check("在跑但没在看的那一栏不给底色", "border-color: rgba(53,214,240,.16); background: transparent;" in css)
check("左轨只写运行状态，不再写「查看中」", "查看中" not in js and "const state = base;" in js)
check("中间舞台只有当前栏占位并带高亮", ".duo-lane.active {\n  display: flex;\n  border-color: var(--accent-line);" in css)
check("高亮画在整行上，三点按钮已并进齿轮", ".duo-tab-row.active" in css
      and "duo-tab-more" not in css and "function duoSyncTabRow(" in js
      and 'class="duo-tab-row${active ? " active"' in js)
check("换组摘掉上一组多出来的栏", 'if (box.dataset.lane !== "a") {\n      box.remove();' in js)
check("克隆新栏不带别人的对话", "stream.innerHTML = \"\";" in js and "const stream = node.querySelector(\".chat-messages\");" in js)
check("栏对象带组号，旧对象画不进新组", "pairId: duoPairId()," in js and "owner.pairId !== duoPairId()" in js
      and "lane.pairId !== duoPairId()" in js)
check("刷新回到上次看的那一组", "duoSavedPair()" in js and "localStorage.setItem(\"duo.pair\"" in js
      and "const saved = duoSavedPair();" in js)
check("连点两个组时旧请求作废", "const seq = (DUO.openSeq || 0) + 1;" in js and "if (seq !== DUO.openSeq) return;" in js)
check("轮询晚到的结果不写进新组", "if (seqAt !== (DUO.openSeq || 0) || duoPairId() !== pairId)" in js and "staleGroup = true; return;" in js)
check("记忆列表晚到也不往新组写", "if ((DUO.openSeq || 0) !== seqAt || duoPairId() !== pairAt) return;" in js)
# 切组会断流（浏览器同站 6 条连接不能被攒满），但后台照跑：
# 后端要能容忍没人订阅 30 分钟起，能力没验完是 6 小时；事件也在缓冲区里按 after 回放
check("切组断流但后台照跑", "old.background = false" in js and "old.background = true" not in js)
check("断流有后端兜底：离线暂停至少半小时", "AUTO_OFFLINE_PAUSE = 1800" in open("mono/api/chat.py", encoding="utf-8").read())
check("断流后切回来能按序号回放事件", "after=${lane.seq}" in js and "RUN_BUFFER_MAX" in open("mono/api/chat.py", encoding="utf-8").read())
check("全部停止走全局接口", '"/api/chat/stop-all"' in js and "所有模型都已停止" in js)

# ---------------- 全部停止：跨组、含单模型 ----------------

async def _stop_all_case():
    async def never():
        while True:
            await asyncio.sleep(0.05)
            yield {"type": "status", "message": "跑着"}

    run_p = chat_api.start_run(sid_p, never())
    run_l = chat_api.start_run(sid_l, never())
    await asyncio.sleep(0.15)
    out = await chat_api.stop_all({"u": "admin"})
    await asyncio.sleep(0.15)
    return out, run_p, run_l


stop_out, run_p, run_l = asyncio.run(_stop_all_case())
stopped_map = stop_out.get("stopped", {}) if isinstance(stop_out, dict) else {}
check(
    "全部停止把两个组都停了",
    bool(stopped_map.get(str(sid_p)) and stopped_map.get(str(sid_l))),
    str(stop_out),
)
check("全部停止后两条任务真的结束", run_p.task.done() and run_l.task.done())
check("共享目录文件清单已删干净", "duoRenderFiles" not in js and "duo-files" not in css
      and "duo-files" not in (ROOT / "mono/static/index.html").read_text(encoding="utf-8"))

# 组内每个模型都能改 / 停 / 删
check("左轨不再挂重复入口，操作只在齿轮里", "data-lane-more" not in js and "function duoLaneMenu(" in js)
check("模型设置弹窗有入口，不是一段没人调用的死代码",
      'id="duo-a-more"' in html and 'id="duo-b-more"' in html
      and "duo-${key}-more" in js and "duoLaneMenu(" in js)
check("模型设置弹窗能改名", 'id="duo-menu-label"' in js and "label: name" in js)
check("模型设置弹窗能换模型", 'id="duo-menu-model"' in js and "provider: q(\"duo-menu-model\").value" in js)
check("模型设置弹窗能换组", 'id="duo-menu-group"' in js and "group: String(q(\"duo-menu-group\")" in js)
check("模型设置弹窗能单独停这一栏", "duo-menu-stop" in js and "/stop?lane=" in js)
check("模型设置弹窗能删这一栏", "duo-menu-del" in js and "/lanes/${key}`, { method: \"DELETE\" }" in js)
check("左轨行样式还在", ".duo-tab-row" in css and ".duo-tab-state" in css)
check("删除后镜头留在原组或退到有模型的组", "async function duoReopen(" in js)

# 浏览器同一个站最多 6 条连接：换组/换栏不能把旧事件流留着不放，
# 否则用一阵子之后切组、下发全卡在连接队列里（「十分钟后 L 组打不开也发不出」）
check("换组时把旧事件流摘掉，不留后台流", "old.background = false" in js
      and "old.background = true" not in js)
check("同一时刻只给正在看的那一栏挂流",
      "key === DUO.tab && !lane.ctrl) duoAttach(key)" in js
      and "if (running && key === DUO.tab) duoAttach(key)" not in js
      and js.count("duoAttach(") <= 6)
check("切栏先断开上一条流", "if (k === want || !lane || !lane.ctrl) return;" in js)
check("切回在跑的栏先补历史再挂流", "duoReload(want, true)" in js and "if (lane.running && !lane.ctrl)" in js)
check("轮询不叠拍", "if (DUO.polling) return;" in js and "DUO.polling = true;" in js and "finally {" in js and "DUO.polling = false;" in js)
check("轮询与开组有超时，堵住时能自己退出来", "timeout: 8000" in js and "timeout: 12000" in js)
check("全组下发也只给当前栏挂流", "if (key === DUO.tab) duoAttach(key)" in js)
# 轮询每 1.5 秒跑一次。duoAttach 开头会把旧流 abort 掉重开，
# 轮询里若无条件调用它，就会每 1.5 秒掐断一次正在跑的流——
# 表现是界面一直在跳、连接不停重连，而后台一件活都没干。
check("轮询不会掐断正在跑的流",
      "key === DUO.tab && !lane.ctrl) duoAttach(key)" in js)
check("先断旧流再请求新组", js.find("Object.values(DUO.lanes || {})") < js.find("await api(`/api/chat/pairs/${pairId}`"))

# 状态不能骗人：跑完 / 服务重启后要自己落回「空闲」，在跑的时候不能一片安静
check("别的组的状态每几秒跟服务端对账", "duoRefreshRailStatus" in js and "DUO.pollTick % 3 === 0" in js)
check("对账只改状态不重建左轨", "async function duoRefreshRailStatus(" in js
      and "row.classList.toggle(\"run\", running);" in js)
check("服务端说没在跑就摘掉死连接", "lane.stale >= 3" in js and "lane.ctrl.abort();" in js)
check("在跑但没状态时兜底写「思考中」", 'lane.running && !lane.waiting) return "思考中…";' in js)
check("等用户确认时不算思考", "lane.waiting = true;" in js and "lane.waiting = false;" in js)
# 没挂流的栏（浏览器同站只给 6 条连接）收不到事件，typing 会停在旧文案上，
# 那句旧话会把「思考中…」挡掉——界面看着像卡住
check("陈旧的 typing 文案会让位给「思考中」", "DUO_TYPING_STALE_MS" in js and "stale" in js)
check("下发后有宽限期，不被旧状态掐掉", "DUO_RUN_GRACE_MS" in js and "dispatchedAt" in js)
check("宽限期内以本地为准", "graceLeft > 0" in js)
check("停止时清掉宽限标记", js.count("lane.dispatchedAt = 0;") >= 2)

# ---------------- 五、状态接口不能被脏数据带崩 ----------------
# notes / pair 详情是两栏页每 1.5 秒轮询一次的状态接口。
# peer_budget 是整数列，万一库里存进一个非数字，直接 int() 会 500，
# 轮询一断，前端就再也拿不到状态——界面看着像「一直在跳但没动静」。
check("预算取值有兜底函数", "def _budget_of(" in api_src)
check("脏预算不再直接 int()", api_src.count('"budget": int(pair.get("peer_budget") or 0)') == 0
      and api_src.count('"budget": _budget_of(pair)') == 2)

_dirty = chat_api._budget_of({"peer_budget": '{"a":0}'})
check("脏预算降级成不限而不是崩", _dirty == -1, f"实际 {_dirty}")
check("正常预算照常读出", chat_api._budget_of({"peer_budget": -1}) == -1
      and chat_api._budget_of({"peer_budget": 5}) == 5
      and chat_api._budget_of({}) == 0)

print()
bad = [name for name, ok, _ in RESULTS if not ok]
for name, ok, detail in RESULTS:
    if not ok:
        print(f"FAIL  {name}  {detail}")
print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(bad)} 项，失败 {len(bad)} 项")
sys.exit(1 if bad else 0)
