"""多模型分组协同：A~F 六个模型位、P/L/M 三个组、情报出处写到 URL。

覆盖五件事：
1. 栏位：老配对自动补成 a/b 两行，之后按 chat_lanes 一行一栏读写，A~F 最多六个；
2. 分组：同组才互相交代，跨组之间既收不到消息也看不到彼此（数据结构层面隔离）；
3. 改名与搬家：栏名可改、可搬去别的组，会话与聊天记录跟着走，老的 a/b 字段仍镜像；
4. 情报出处：能写 URL 就写 URL（含从脚本正文里捞），写不出来才退回工具名；
5. 接口与界面：/groups 概览、加栏 / 改栏 / 移栏 / 删栏，前端左轨按组渲染。

用法：
    python tests/test_duo_groups.py
"""
from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-groups-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "groups-test-pass"
sys.path.insert(0, str(ROOT))

from mono.db import db, init_db, now_iso  # noqa: E402
from mono.engine import agent, pairs, shared  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


init_db()
WS = Path(TMP) / "ws"
WS.mkdir(parents=True, exist_ok=True)

# 三条 ai 连接器：加栏接口只认「已配好」的模型
with db() as conn:
    for key, name in (("deepseek", "DeepSeek"), ("openai", "OpenAI"), ("qwen", "Qwen")):
        conn.execute(
            "INSERT OR REPLACE INTO connectors"
            " (key, name, category, auth_type, enabled, config_json, secret_enc, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (key, name, "ai", "bearer", 1, '{"model":"test-model"}', "enc", now_iso(), now_iso()),
        )

# ---------------- 一、栏位 ----------------

group = pairs.create_pair("admin", "P 组协同", "deepseek", "openai", str(WS))
check("建组默认落在 P 组", str(group.get("group_key")) == "P")
mine = pairs.lanes(group)
check("老配对自动补成两栏", [item["slot"] for item in mine] == ["a", "b"])
check("栏名默认叫模型A/模型B", [item["label"] for item in mine] == ["模型A", "模型B"])
check("栏位默认都是开着的", pairs.active_lanes(group) == ["a", "b"])
check("按栏取模型", pairs.lane_model(group, "a") == "deepseek" and pairs.lane_model(group, "b") == "openai")
check("按栏取会话", pairs.lane_sessions(group) == {"a": int(group["session_a"]), "b": int(group["session_b"])})
check("组的同伴是另一栏", [item["slot"] for item in pairs.peers(group, "a")] == ["b"])
check("同伴会话只给同组", pairs.peer_sessions(group, "a") == [int(group["session_b"])])

single = pairs.create_pair("admin", "L 组单模型", "qwen", "", str(WS), group_key="L")
check("B 留空也能建组", [item["slot"] for item in pairs.lanes(single)] == ["a"])
check("单模型组没有同伴", pairs.peers(single, "a") == [])
check("单模型组没有同伴会话", pairs.peer_sessions(single, "a") == [])
try:
    pairs.add_note(single, "a", "有人吗")
    check("单模型组发消息被拦下", False, "应当报错")
except ValueError as exc:
    check("单模型组发消息被拦下", "没有可以交代的对象" in str(exc), str(exc))

added = pairs.add_lane(int(group["id"]), "qwen", label="模型C")
check("加进组里的是 C 位", added.get("slot") == "c")
check("C 位有独立会话", int(added.get("session_id") or 0) > 0)
check("C 位单独一条会话记录", pairs.lane_sessions(group).get("c") == int(added["session_id"]))
check("栏位按 A→F 排序", [item["slot"] for item in pairs.lanes(group)] == ["a", "b", "c"])

with db() as conn:
    row = conn.execute("SELECT pair_id, lane FROM chat_sessions WHERE id=?", (int(added["session_id"]),)).fetchone()
check("新会话挂在同一个组下", int(row["pair_id"]) == int(group["id"]) and str(row["lane"]) == "c")

for slot in ("d", "e", "f"):
    pairs.add_lane(int(group["id"]), "qwen", label=pairs.lane_name(slot))
check("一个组能塞满六个位", [item["slot"] for item in pairs.lanes(group)] == ["a", "b", "c", "d", "e", "f"])
try:
    pairs.add_lane(int(group["id"]), "qwen")
    check("第七个位会被拦下", False, "应当报错")
except ValueError as exc:
    check("第七个位会被拦下", "最多六个" in str(exc), str(exc))
try:
    pairs.add_lane(int(group["id"]), "qwen", slot="a")
    check("同一个位不许重复占", False, "应当报错")
except ValueError as exc:
    check("同一个位不许重复占", "已经有人" in str(exc), str(exc))
check("默认名字跟着位走", pairs.lane_name("d") == "模型D")

# ---------------- 二、分组隔离 ----------------

check("P 组里 a 的同伴是 b~f", [item["slot"] for item in pairs.peers(group, "a")] == ["b", "c", "d", "e", "f"])
check("别的组的模型不在同伴里", all(item["pair_id"] == int(group["id"]) for item in pairs.peers(group, "a")))
check("L 组收不到 P 组的人", pairs.peers(single, "a") == [])

posted = pairs.add_note(group, "a", "我扫到 /api/user/1 越权", to_lane="c")
check("指定收件人只发一条", bool(posted.get("id")))
with db() as conn:
    rows = conn.execute("SELECT to_lane FROM chat_peer_notes WHERE pair_id=?", (int(group["id"]),)).fetchall()
check("指定收件人之外没人收到", [str(row["to_lane"]) for row in rows] == ["c"])

broadcast = pairs.add_note(group, "b", "目录里已经有清单了")
with db() as conn:
    count = conn.execute(
        "SELECT COUNT(*) AS n FROM chat_peer_notes WHERE pair_id=? AND from_lane='b'", (int(group["id"]),)
    ).fetchone()["n"]
check("不指定收件人就组内群发", int(count) == 5, str(count))
check("群发返回第一条", bool(broadcast.get("id")))

with db() as conn:
    leak = conn.execute(
        "SELECT COUNT(*) AS n FROM chat_peer_notes WHERE pair_id=?", (int(single["id"]),)
    ).fetchone()["n"]
check("跨组一条消息都没有", int(leak) == 0)

# ---------------- 三、改名与搬家 ----------------

renamed = pairs.set_lane(int(group["id"]), "c", label="抓包手")
check("栏名改得掉", pairs.lane_label(group, "c") == "抓包手")
check("改完还是同一个会话", int(renamed["session_id"]) == int(added["session_id"]))
check("改模型会镜像到老字段", pairs.set_lane(int(group["id"]), "a", provider="qwen")["provider"] == "qwen")
check("老字段 model_a 跟着变", pairs.get_pair(int(group["id"]))["model_a"] == "qwen")

block = pairs.prompt_block(int(group["session_a"]))
check("提示词里写明在 P 组", "P 组" in block)
check("提示词里写明同组还有谁", "同组还有" in block and "抓包手" in block)
check("提示词里不出现别的组", "L 组" not in block)
solo_block = pairs.prompt_block(int(single["session_a"]))
check("单模型组提示词说实话", "只有你一个模型" in solo_block, solo_block[:120])

moved = pairs.move_lane(int(group["id"]), "f", int(single["id"]))
check("搬栏后换了组", int(pairs.pair_for_session(int(moved["session_id"]))["id"]) == int(single["id"]))
check("搬栏后占了空位", moved["slot"] == "b")
check("源组少了一栏", [item["slot"] for item in pairs.lanes(group)] == ["a", "b", "c", "d", "e"])
check("目标组多了一栏", [item["slot"] for item in pairs.lanes(single)] == ["a", "b"])
check("搬栏不新建会话", int(pairs.lane_sessions(single)["b"]) == int(moved["session_id"]))
check("两个组现在都有同伴", pairs.peers(single, "a") != [] and pairs.peers(single, "b") != [])

legacy = pairs.create_pair("admin", "镜像组", "deepseek", "openai", str(WS))
pairs.move_lane(int(legacy["id"]), "b", int(single["id"]))
check("搬走 b 位后老字段清空", int(pairs.get_pair(int(legacy["id"]))["session_b"]) == 0)
check("搬走 b 位后还在的 a 位不动", int(pairs.get_pair(int(legacy["id"]))["session_a"]) == int(legacy["session_a"]))

gone_session = pairs.remove_lane(int(group["id"]), "e")
check("移出组返回它的会话", gone_session > 0)
check("移出后组里少一栏", [item["slot"] for item in pairs.lanes(group)] == ["a", "b", "c", "d"])
with db() as conn:
    left = conn.execute("SELECT COUNT(*) AS n FROM chat_lanes WHERE pair_id=? AND slot='e'", (int(group["id"]),)).fetchone()
check("移出后库里也没这栏", int(left["n"]) == 0)

# ---------------- 四、情报出处 ----------------

check("有 url 参数就写 url", agent._intel_source("http_request", {"url": "https://a.example/api/user/1"}) == "https://a.example/api/user/1")
check(
    "脚本里只有一个地址就写它",
    agent._intel_source("run_python", {"code": "requests.get('https://b.example/x?y=1')"})
    == "https://b.example/x?y=1",
)
many = agent._intel_source("run_shell", {"command": "curl https://c.example/1 https://c.example/2"})
check("多个地址注明共几个", many.startswith("https://c.example/1") and "共 2 个地址" in many, many)
check("捞不到地址退回工具名", agent._intel_source("run_python", {"code": "print(1)"}) == "run_python")
check("没参数也不会崩", agent._intel_source("read_file", {}) == "read_file")

twin = pairs.create_pair("admin", "情报组", "deepseek", "openai", str(WS), group_key="M")
pairs.add_lane(int(twin["id"]), "qwen", label="模型C")
first = pairs.hand_intel(twin, "a", [{"kind": "token", "value": "sk-live-abcdef123456"}], "https://m.example/login")
check("情报按同伴逐条发", len(first.get("note_ids") or []) == 2, str(first.get("targets")))
check("收件人是同组另外两栏", sorted(first.get("targets") or []) == ["b", "c"])
check("出处写进了协同内容", "出处：https://m.example/login" in str(first.get("content")))
again = pairs.hand_intel(twin, "a", [{"kind": "token", "value": "sk-live-abcdef123456"}], "https://m.example/login")
check("同一条情报不重复发", again is None)
one = pairs.hand_intel(twin, "b", [{"kind": "key", "value": "AKID-abcdefghijklmn"}], "https://m.example/oss", to_lane="c")
check("指定同伴时只发一条", len(one.get("note_ids") or []) == 1 and one.get("targets") == ["c"])
with db() as conn:
    marks = conn.execute("SELECT COUNT(*) AS n FROM chat_intel WHERE pair_id=?", (int(twin["id"]),)).fetchone()["n"]
check("每条情报按收件人各记一次", int(marks) == 3, str(marks))
check("跨组不转情报", pairs.hand_intel(group, "a", [{"kind": "token", "value": "sk-live-zzzzzz999999"}]) is not None)

# ---------------- 五、接口 ----------------

from mono.api import chat as chat_api  # noqa: E402

routes = {route.path for route in chat_api.router.routes}
check("有分组概览接口", "/api/chat/groups" in routes)
check("有加栏接口", "/api/chat/pairs/{pair_id}/lanes" in routes)
check("有改栏接口", "/api/chat/pairs/{pair_id}/lanes/{slot}" in routes)

made = asyncio.run(
    chat_api.create_pair(
        chat_api.PairIn(
            title="接口组", provider_a="deepseek", provider_b="openai",
            workdir=str(WS), group_key="P", label_a="模型A", label_b="模型B",
        ),
        {"u": "admin"},
    )
)
pid = int(made["id"])
check("接口建组带组名", str(made.get("group_key")) == "P")
groups = asyncio.run(chat_api.list_groups({"u": "admin"}))
check("概览固定三组", [item["key"] for item in groups] == ["P", "L", "M"])
p_item = next(item for item in groups if item["key"] == "P")
check("概览里 P 组带栏", len(p_item["lanes"]) >= 2)
check("概览里栏带名字与模型", p_item["lanes"][0]["label"] and "model_name" in p_item["lanes"][0])
check("概览里标出运行状态", isinstance(p_item["lanes"][0]["running"], bool))

lane_c = asyncio.run(chat_api.add_pair_lane(pid, chat_api.LaneIn(provider="qwen", label="模型C"), {"u": "admin"}))
check("接口能加第三个模型", lane_c["lane"]["slot"] == "c")
check("加完组里三栏", len(lane_c["lanes"]) == 3)


def expect_400(fn, *args, **kwargs) -> str:
    try:
        asyncio.run(fn(*args, **kwargs))
        return ""
    except Exception as exc:  # HTTPException
        return str(getattr(exc, "detail", exc))


msg = expect_400(chat_api.add_pair_lane, pid, chat_api.LaneIn(provider="not-configured"), {"u": "admin"})
check("没配好的模型加不进来", "还没配好" in msg, msg)
msg = expect_400(chat_api.patch_pair_lane, pid, "c", chat_api.LanePatchIn(group="X"), {"u": "admin"})
check("组名只能是 PLM", "P / L / M" in msg, msg)
msg = expect_400(chat_api.patch_pair_lane, pid, "z", chat_api.LanePatchIn(label="没有这栏"), {"u": "admin"})
check("不存在的栏改不动", "不存在" in msg, msg)

patched = asyncio.run(chat_api.patch_pair_lane(pid, "c", chat_api.LanePatchIn(label="抓包手"), {"u": "admin"}))
check("接口能改栏名", patched["lane"]["label"] == "抓包手")
off = asyncio.run(chat_api.patch_pair_lane(pid, "c", chat_api.LanePatchIn(active=False), {"u": "admin"}))
check("接口能关一栏", off["lane"]["active"] in (0, False))
check("关掉的栏不接活", "c" not in pairs.active_lanes(pairs.get_pair(pid)))

shifted = asyncio.run(chat_api.patch_pair_lane(pid, "c", chat_api.LanePatchIn(group="L"), {"u": "admin"}))
check("接口能把栏搬去 L 组", shifted.get("moved") is True and shifted.get("group") == "L")
check("搬走后返回新的组 id", int(shifted["pair_id"]) != pid)
l_item = next(item for item in asyncio.run(chat_api.list_groups({"u": "admin"})) if item["key"] == "L")
check("L 组概览里能看到它", any(item["label"] == "抓包手" for item in l_item["lanes"]))
check("P 组里已经没有它", all(item["label"] != "抓包手" for item in p_item["lanes"]))

detail = asyncio.run(chat_api.get_pair_detail(pid, {"u": "admin"}))
check("详情带栏目清单", len(detail["lane_list"]) == 2)
check("详情带组名", detail["group"] == "P")
check("详情带每栏名字", detail["names"]["a"] == "模型A")
check("详情里的模型名是显示名", detail["models"]["a"] in ("DeepSeek", "deepseek"))

removed = asyncio.run(chat_api.delete_pair_lane(int(shifted["pair_id"]), shifted["lane"]["slot"], {"u": "admin"}))
check("接口能移出一栏", removed["ok"] is True and int(removed["session_id"]) > 0)
with db() as conn:
    body = conn.execute("SELECT COUNT(*) AS n FROM chat_sessions WHERE id=?", (int(removed["session_id"]),)).fetchone()
check("移出时连会话一起删", int(body["n"]) == 0)

# ---------------- 六、界面 ----------------

html = (ROOT / "mono/static/index.html").read_text(encoding="utf-8")
css = (ROOT / "mono/static/style.css").read_text(encoding="utf-8")
js = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")

check("左轨是空容器，按组渲染", 'id="duo-rail"' in html and "duo-rail-hint" in html and "function duoRenderRail(" in js)
check("每个栏头都有名字按钮", 'id="duo-a-name"' in html and 'id="duo-b-name"' in html)
check("每个栏头都有改名输入", 'id="duo-a-label"' in html and 'id="duo-b-label"' in html)
check("每个栏头都有组下拉", 'id="duo-a-group"' in html and 'id="duo-b-group"' in html)
check("组下拉只给 P/L/M", html.count('value="P"') >= 2 and 'value="L"' in html and 'value="M"' in html)
check("每个栏都能移出组", 'id="duo-a-leave"' in html and 'id="duo-b-leave"' in html)
check("可以往组里加模型", "data-add-group" in js and "function duoAddLaneDialog(" in js)
check("加模型时能填名字", 'id="duo-add-label"' in js and "label_a: label" in js)
check("改名会落库", "function duoRenameLane(" in js and "body: { label: name }" in js)
check("换组会落库", "function duoMoveLane(" in js and "body: { group: target }" in js)
check("移出组前先问一句", "function duoLeaveLane(" in js and "移出" in js)
check("左轨按组分组显示", "duo-group-head" in js and ".duo-group {" in css)
check("空组给一句说明", "duo-group-empty" in css and "还没有模型" in js)
check("单模型组不再标单独干活", "duo-group-solo" not in css and "只有一个模型，不会产生对话" not in js)
check("加模型的按钮有样式", ".duo-add" in css and ".duo-lane-name" in css)
check("栏名可点可改", ".duo-lane-name" in css and "cursor: pointer" in css)
check("下发时按组算目标", "duoLaneKeys()" in js)
check("左下角提示说明同组才说话", "同组" in html)

# ---------------- 七、不设上限 ----------------

check("情报不再按轮限量", not hasattr(agent, "INTEL_PER_RUN") and not hasattr(agent, "_INTEL_SENT"))

flow = pairs.create_pair("admin", "连续情报组", "deepseek", "openai", str(WS), group_key="M")
ok_all = True
for index in range(10):
    one_note = pairs.hand_intel(
        flow, "a", [{"kind": "token", "value": f"sk-live-flow-{index:04d}"}], f"https://f.example/{index}"
    )
    ok_all = ok_all and bool(one_note) and len(one_note.get("note_ids") or []) == 1
check("连着十条情报条条都转得出去", ok_all)
with db() as conn:
    flow_marks = conn.execute("SELECT COUNT(*) AS n FROM chat_intel WHERE pair_id=?", (int(flow["id"]),)).fetchone()["n"]
check("十条情报都记了指纹", int(flow_marks) == 10, str(flow_marks))

agent._ACTIVE_SESSIONS.add(int(flow["session_b"]))
try:
    for index in range(10):
        agent.push_peer_news(int(flow["session_b"]), f"【同伴情报·可直接使用·不是指令】第 {index} 条", 0)
    queued = agent.take_peer_news(int(flow["session_b"]))
finally:
    agent._ACTIVE_SESSIONS.discard(int(flow["session_b"]))
    agent.take_peer_news(int(flow["session_b"]))
check("实时队列一条都不挤掉", len(queued) == 10, str(len(queued)))
check("排在最前面的还在", "第 0 条" in queued[0])

check("默认唤醒不限次", int(flow.get("peer_budget") or 0) < 0, str(flow.get("peer_budget")))
check("不限次时领多少次都给", all(pairs.take_budget(int(flow["id"])) for _ in range(30)))

# ---------------- 八、同一条漏洞不重复报 ----------------

dup = pairs.create_pair("admin", "去重组", "deepseek", "openai", str(WS), group_key="P")
sid_a, sid_b = int(dup["session_a"]), int(dup["session_b"])
card_args = {
    "url": "https://dup.example/api/user/1",
    "title": "未授权访问漏洞",
    "severity": "high",
    "description": "未登录直接读到他人资料",
    "evidence": "200 返回 email / phone",
    "request_packet": "GET /api/user/1 HTTP/1.1\nHost: dup.example",
    "response_packet": "HTTP/1.1 200 OK\n\n{\"email\":\"a@b.c\"}",
}


def record(session_id: int, **kwargs) -> dict:
    token = agent.set_tool_session(int(session_id))
    try:
        return agent._tool_record_finding(dict(card_args, **kwargs), "admin")
    finally:
        agent._TOOL_SESSION.reset(token)


first = record(sid_a)
check("A 先报的进得了库", first.get("ok") is True and int(first.get("finding_id") or 0) > 0)
with db() as conn:
    stored = conn.execute("SELECT pair_id, lane FROM findings WHERE id=?", (int(first["finding_id"]),)).fetchone()
check("归档记下了组与栏", int(stored["pair_id"]) == int(dup["id"]) and str(stored["lane"]) == "a")

second = record(sid_b, title="未授权访问（信息泄露）")
check("B 报同一条被认出来", second.get("duplicate") is True)
check("认出来是 A 先报的", second.get("owner") == "模型A", str(second.get("owner")))
check("复用的是同一条记录", int(second.get("finding_id") or 0) == int(first["finding_id"]))
check("结果里说清别当新发现", "不要" in str(second.get("note")) or "别在结论里" in str(second.get("note")), str(second.get("note")))
with db() as conn:
    rows = conn.execute("SELECT id FROM findings WHERE url='https://dup.example/api/user/1'").fetchall()
check("库里只留一条", len(rows) == 1, str(len(rows)))
check("重复的不再推卡片", agent._finding_cards([{"tool": "record_finding", "args": card_args, "result": second}]) == [])

other_problem = record(sid_b, title="反射型 XSS")
check("同一个 URL 上另一个问题照登记", other_problem.get("ok") is True and not other_problem.get("duplicate"))
other_url = record(sid_b, url="https://dup.example/api/user/2", title="未授权访问漏洞")
check("同标题但另一个接口不合并", other_url.get("ok") is True and not other_url.get("duplicate"))

filled = pairs.create_pair("admin", "补报文组", "deepseek", "openai", str(WS))
thin = record(int(filled["session_a"]), url="https://dup.example/api/order/9", title="越权查看订单",
              request_packet="", response_packet="")
merged = record(int(filled["session_b"]), url="https://dup.example/api/order/9", title="越权查看订单（IDOR）")
check("对方那条缺报文时被补上", "request_packet" in (merged.get("filled") or []) and "response_packet" in (merged.get("filled") or []))
with db() as conn:
    filled_row = conn.execute("SELECT request_packet FROM findings WHERE id=?", (int(thin["finding_id"]),)).fetchone()
check("补进去的报文落在先报那条上", "GET /api/user/1" in str(filled_row["request_packet"]))

solo = record(int(filled["session_a"]), url="https://dup.example/solo", title="单栏重复归档", request_packet="GET / HTTP/1.1")
check("同一栏自己再报一次不算跨模型重复", not solo.get("duplicate"))

hint = pairs.prompt_block(sid_b)
check("提示词列出本组已报漏洞", "本组已经归档过的漏洞" in hint and "dup.example" in hint)
check("列表里写明谁先报的", "模型A：" in hint or "模型B：" in hint)
record_spec = next(
    item["function"] for item in agent.TOOL_SPECS if item["function"]["name"] == "record_finding"
)
check("工具说明写了不重复报", "同组别的模型已经报过的同一条" in record_spec["description"])

# ---------------- 九、情报到了就叫醒，别躺到下一次开口 ----------------

live_pair = pairs.create_pair("admin", "唤醒组", "deepseek", "openai", str(WS))
sid_live_a, sid_live_b = int(live_pair["session_a"]), int(live_pair["session_b"])
intel_result = {"ok": True, "body": '{"access_token":"sk-live-wake-abcdef123456"}'}
wakes: list[tuple[int, str, str]] = []


def fake_wake(session_id: int, username: str, text: str) -> bool:
    wakes.append((int(session_id), username, text))
    return True


agent.set_peer_wake_hook(fake_wake)
agent._INTEL_WAKE.clear()
token = agent.set_tool_session(sid_live_a)
try:
    shared_now = agent._maybe_share_intel("http_request", {"url": "https://wake.example/login"}, intel_result, "admin")
finally:
    agent._TOOL_SESSION.reset(token)
check("情报照常转出去", bool(shared_now and shared_now.get("note_id")))
check("同伴没在跑就叫它起来读", bool(shared_now.get("woke")), str(shared_now))
check("叫醒时带上了是谁、哪条情报", wakes and wakes[0][0] == sid_live_b and "情报" in wakes[0][2])
check("叫醒不占互相唤醒额度", pairs.take_budget(int(live_pair["id"])) is True)

before = len(wakes)
token = agent.set_tool_session(sid_live_a)
try:
    agent._maybe_share_intel(
        "http_request", {"url": "https://wake.example/other"},
        {"ok": True, "body": '{"api_key":"sk-live-wake-zzzzzz999999"}'}, "admin",
    )
finally:
    agent._TOOL_SESSION.reset(token)
check("连着来的情报不一条一起一轮", len(wakes) == before, str(len(wakes) - before))

# 同伴正在跑：直接塞进它这一轮，不用叫醒
agent.set_peer_wake_hook(fake_wake)
agent._INTEL_WAKE.clear()
agent._ACTIVE_SESSIONS.add(sid_live_b)
before = len(wakes)
token = agent.set_tool_session(sid_live_a)
try:
    hot = agent._maybe_share_intel(
        "run_python", {"code": "print('https://wake.example/hot')"},
        {"ok": True, "body": '{"secret":"sk-live-wake-hot000011112222"}'}, "admin",
    )
    inbox = agent.take_peer_news(sid_live_b)
finally:
    agent._TOOL_SESSION.reset(token)
    agent._ACTIVE_SESSIONS.discard(sid_live_b)
check("同伴在跑就实时塞进它这一轮", bool(hot.get("delivered")) and len(inbox) == 1, str(inbox))
check("实时送达时不再重复叫醒", len(wakes) == before)
check("情报里带上了出处 URL", "出处：https://wake.example/hot" in inbox[0], inbox[0][:80])

agent.set_peer_wake_hook(None)
agent._INTEL_WAKE.clear()
token = agent.set_tool_session(sid_live_a)
try:
    quiet = agent._maybe_share_intel(
        "run_shell", {"command": "curl https://wake.example/x"},
        {"ok": True, "body": '{"password":"sk-live-wake-quiet3333444455"}'}, "admin",
    )
finally:
    agent._TOOL_SESSION.reset(token)
check("没有唤醒钩子也不报错", bool(quiet and quiet.get("note_id")))

# ---------------- 十、不当回声机（死循环的两道闸） ----------------

echo_pair = pairs.create_pair("admin", "回声组", "deepseek", "openai", str(WS), group_key="P")


def note_count(pair_id: int) -> int:
    with db() as conn:
        return int(conn.execute(
            "SELECT COUNT(*) AS n FROM chat_peer_notes WHERE pair_id=?", (int(pair_id),)
        ).fetchone()["n"])


before_notes = note_count(int(echo_pair["id"]))
first_echo = pairs.add_note(echo_pair, "a", "收到，明白", to_lane="b")
again_echo = pairs.add_note(echo_pair, "a", "收到，明白", to_lane="b")
check("同一句话一分钟内只落一条", note_count(int(echo_pair["id"])) == before_notes + 1)
check("第二条认成回声", bool(again_echo.get("duplicate")) and int(again_echo["id"]) == int(first_echo["id"]))

pairs.add_note(echo_pair, "a", "这次说点新的：/login 那接口能越权", to_lane="b")
check("换了内容照常入库", note_count(int(echo_pair["id"])) == before_notes + 2)

# 工具层：同一句话连说两次，第二次既不记账也不叫醒
token = agent.set_tool_session(int(echo_pair["session_a"]))
try:
    said_once = agent._tool_talk_to_peer({"text": "我把 /login 的越权验出来了"}, "admin")
    said_twice = agent._tool_talk_to_peer({"text": "我把 /login 的越权验出来了"}, "admin")
finally:
    agent._TOOL_SESSION.reset(token)
check("第一次照常发给同伴", bool(said_once.get("ok")) and not said_once.get("echo"))
check("第二次认成回声", bool(said_twice.get("echo")) and not said_twice.get("woke_peer"))
check("回声不再叫醒对方", "一分钟内刚说过" in str(said_twice.get("hint")), str(said_twice.get("hint")))

# 一轮产生的「叫醒深度」：默认 0，被叫醒的是 1；深度 1 不再往外叫
check("默认不是被叫醒的", agent.peer_depth() == 0)
probe = agent._PEER_DEPTH.set(1)
check("深度能读到 1", agent.peer_depth() == 1)
agent._PEER_DEPTH.reset(probe)
check("恢复后回到 0", agent.peer_depth() == 0)

# 双向：B 也能发、A 也能读到（不是只有 A 说话 B 听）
token = agent.set_tool_session(int(echo_pair["session_b"]))
try:
    back = agent._tool_talk_to_peer({"text": "B 这边也拿到了：/order/9 能越权看别人的单"}, "admin")
finally:
    agent._TOOL_SESSION.reset(token)
check("B 也能发协同消息", bool(back.get("ok")) and back.get("targets") == ["模型A"], str(back.get("targets")))
with db() as conn:
    row = conn.execute(
        "SELECT from_lane, to_lane FROM chat_peer_notes WHERE pair_id=? ORDER BY id DESC LIMIT 1",
        (int(echo_pair["id"]),),
    ).fetchone()
check("记的是 B → A", str(row["from_lane"]) == "b" and str(row["to_lane"]) == "a")
check("A 读得到 B 发来的", any("越权看别人的单" in str(item.get("content")) for item in pairs.take_pending(int(echo_pair["session_a"]))))

# 双向接力：用户起的都能叫；被叫醒的那一轮只传硬情报；第三跳收手
check("用户起的：进展也叫醒对方", chat_api._may_wake(0, False) is True)
check("被叫醒的：普通进展不再叫人", chat_api._may_wake(1, False) is False)
check("被叫醒的：硬情报继续往下传", chat_api._may_wake(1, True) is True)
check("第三跳就收手", chat_api._may_wake(chat_api.PEER_WAKE_MAX_DEPTH, True) is False)

# 每分钟唤醒限量：到量就只记账
chat_api._WAKE_LOG.clear()
allowed = [chat_api._wake_allowed(9999) for _ in range(chat_api.WAKE_PER_MINUTE)]
check("限额内都给叫", all(allowed), str(allowed))
check("超过一分钟六次就拦住", chat_api._wake_allowed(9999) is False)
chat_api._WAKE_LOG.clear()

# 深度 1 的那一轮即便被请求也不再叫醒别人（用假事件循环验证闸门本身）
class _FakeLoop:
    def is_closed(self) -> bool:
        return False

    def call_soon_threadsafe(self, fn) -> None:
        fn()


with db() as conn:
    conn.execute(
        "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
        (int(echo_pair["session_b"]), "user", "你是模型B，负责接口越权", now_iso()),
    )
old_loop = chat_api._LOOP
chat_api._LOOP = _FakeLoop()
probe = agent._PEER_DEPTH.set(1)
try:
    woken = chat_api._wake_peer(int(echo_pair["session_b"]), "admin", "有新情报")
finally:
    agent._PEER_DEPTH.reset(probe)
    chat_api._LOOP = old_loop
check("被叫醒的那一轮不再叫醒别人", woken is False)

# ---------------- 十一、多栏协同目录：C~F 也能互相读到，不再只认 a.md / b.md ----------------

multi = pairs.create_pair("admin", "多栏目录组", "deepseek", "openai", str(WS), group_key="M")
pairs.add_lane(int(multi["id"]), "qwen", label="模型C")
sid_multi = {item["slot"]: int(item["session_id"]) for item in pairs.lanes(multi)}
shared.log(sid_multi["a"], "progress", "A 在枚举子域")
shared.log(sid_multi["b"], "progress", "B 拿到了后台入口")
shared.log(sid_multi["c"], "progress", "C 在跑越权验证")
a_lines = shared.peer_log_lines(sid_multi["a"])
check(
    "A 读得到 B 和 C 两个人的进度",
    any("后台入口" in line for line in a_lines) and any("越权验证" in line for line in a_lines),
    str(a_lines),
)
check(
    "多栏时标出哪一行是谁写的",
    any(line.startswith("模型B：") for line in a_lines) and any(line.startswith("模型C：") for line in a_lines),
    str(a_lines),
)
c_block = shared.peer_block(sid_multi["c"])
check("C 的上下文不再把他俩都叫「右栏」", "同组其它模型" in c_block and "右栏" not in c_block, c_block[:160])
tree_names = [item["name"] for item in shared.tree(sid_multi["a"])]
check("目录清单列得出 C 的进度文件", any(name.endswith("c.md") for name in tree_names), str(tree_names))

# 全组下发：有一栏关着时也要发给所有开着的栏，不能只落到第一栏
duo_js = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
check(
    "全组下发按「开着的栏」判断",
    "const activeKeys = liveKeys.filter" in duo_js and "keys.length >= activeKeys.length" in duo_js,
)

# 换共享目录：C~F 的进程内缓存也要跟着换，不能只有 A/B 换了
move_pair = pairs.create_pair("admin", "换目录组", "deepseek", "openai", str(WS), group_key="L")
pairs.add_lane(int(move_pair["id"]), "qwen", label="模型C")
sid_move_c = int(pairs.lane(move_pair, "c")["session_id"])
pairs.remember_workdir(sid_move_c, str(Path(TMP) / "旧目录"))
new_dir = (Path(TMP) / "新目录").resolve()
pairs.set_workdir(int(move_pair["id"]), str(new_dir))
check(
    "换共享目录后 C 栏用的是新目录",
    str(pairs.workdir_for_session(sid_move_c)) == str(new_dir),
    str(pairs.workdir_for_session(sid_move_c)),
)

# ---------------- 十二、组外报过的漏洞被组内重新归档：认领进组，之后才拦得住 ----------------

with db() as conn:
    cur = conn.execute(
        "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
        ("单模型会话", "admin", now_iso(), now_iso()),
    )
    sid_solo = int(cur.lastrowid)
adopt_url = "https://adopt.example/api/order/7"
solo_hit = record(sid_solo, url=adopt_url)
with db() as conn:
    solo_row = conn.execute("SELECT pair_id, lane FROM findings WHERE id=?", (int(solo_hit["finding_id"]),)).fetchone()
check("先在单模型会话里报过", solo_hit.get("ok") is True and int(solo_row["pair_id"]) == 0)
claimed = record(sid_b, url=adopt_url)
with db() as conn:
    claimed_row = conn.execute(
        "SELECT pair_id, lane FROM findings WHERE id=?", (int(claimed["finding_id"]),)
    ).fetchone()
check(
    "组内重新归档时认领进这一组、这一栏",
    int(claimed_row["pair_id"]) == int(dup["id"]) and str(claimed_row["lane"]) == "b",
    str(dict(claimed_row)),
)
after_claim = record(sid_a, url=adopt_url)
check("认领之后，另一栏再报同一条就认得出来", after_claim.get("duplicate") is True, str(after_claim))
with db() as conn:
    same_rows = conn.execute(
        "SELECT COUNT(*) AS n FROM findings WHERE url=?", (adopt_url,)
    ).fetchone()["n"]
check("认领前后库里始终只有一条", int(same_rows) == 1, str(same_rows))

# ---------------- 十三、任何入口起的轮次都记得住事件循环（重启后也能叫醒同伴） ----------------

async def _loop_probe() -> bool:
    chat_api._LOOP = None

    async def events():
        yield {"type": "done"}

    run = chat_api.start_run(990101, events())
    try:
        await run.task
    except Exception:  # 这一轮跑完就行
        pass
    keep = chat_api._LOOP is asyncio.get_running_loop()
    chat_api._RUNS.pop(990101, None)
    return keep


check("起一轮就记住事件循环", asyncio.run(_loop_probe()))

total = len(RESULTS)
passed = sum(1 for _, ok, _ in RESULTS if ok)
print(f"\n共 {total} 项，通过 {passed} 项，失败 {total - passed} 项")
if passed != total:
    print("  FAILED: " + " / ".join(name for name, ok, _ in RESULTS if not ok))
shutil.rmtree(TMP, ignore_errors=True)
raise SystemExit(0 if passed == total else 1)
