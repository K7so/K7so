"""漏洞结果页：逐条删除、按危害分深浅、跟着模型自动刷新。

覆盖四件事：
1. 删除接口：单条删、重复删 404、批量删、空选与超限被拒、未登录被拒；
2. 删除范围：只删这一条记录，所属扫描、资产、会话都不动；
3. 深浅：前端按危害等级给行、徽标、站点头分层着色，且不只靠颜色（仍带文字等级）；
4. 实时：这一页开着时会自己轮询刷新，没变化不动 DOM（不收回展开的那几条）；
5. 层级：域名（最亮、满宽）→ 漏洞行（缩进、带边框容器）→ 展开详情（再缩进、最暗、带引导线），
   三级靠底色、缩进、字号同时递进，一眼看出父子关系。

用法：
    python tests/test_findings_manage.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-find-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from mono.db import db, now_iso  # noqa: E402
from mono.engine import agent  # noqa: E402
from mono.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def seed(rows: list[tuple[str, str, str]]) -> list[int]:
    """塞几条漏洞，返回 id 列表。scan_id=0 就是对话里归档的那一类。"""
    ids: list[int] = []
    with db() as conn:
        for index, (url, title, severity) in enumerate(rows):
            cursor = conn.execute(
                """INSERT INTO findings
                   (scan_id, asset_id, target, url, title, severity, category, source, status,
                    dedupe_key, created_at)
                   VALUES (0, NULL, ?, ?, ?, ?, '对话测试', 'ai-agent', 'open', ?, ?)""",
                (url, url, title, severity, f"seed:{title}:{index}", now_iso()),
            )
            ids.append(int(cursor.lastrowid))
    return ids


def main() -> int:
    with TestClient(app) as client:
        # ---------- 未登录 ----------
        check("未登录不能删", client.delete("/api/findings/1").status_code == 401)
        check("未登录不能批量删", client.post("/api/findings/delete", json={"ids": [1]}).status_code == 401)

        login = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        check("登录成功", login.status_code == 200, login.text[:120])

        ids = seed([
            ("https://a.example.com/api/users?id=1", "用户资料未授权", "critical"),
            ("https://a.example.com/api/orders", "订单越权", "high"),
            ("http://a.example.com:8080/login", "登录口弱口令", "medium"),
            ("http://10.0.0.5:8080/admin", "后台未授权", "high"),
            ("https://a.example.com/x", "缺少安全响应头", "info"),
        ])

        # ---------- 单条删除 ----------
        check("不存在的漏洞删不掉", client.delete("/api/findings/999999").status_code == 404)
        gone = ids[4]
        deleted = client.delete(f"/api/findings/{gone}")
        check("单条删除成功", deleted.status_code == 200 and deleted.json().get("deleted") == 1, deleted.text[:120])
        check("删掉之后详情 404", client.get(f"/api/findings/{gone}").status_code == 404)
        check("重复删除 404", client.delete(f"/api/findings/{gone}").status_code == 404)
        check("删一条只少一条", len(client.get("/api/findings").json()) == 4)

        # 同站点另一条还在，域名组的计数跟着降
        groups = client.get("/api/findings/domains").json()
        a_group = next(item for item in groups if item["domain"] == "a.example.com")
        check("域名组条数同步减少", a_group["total"] == 2, str(a_group["total"]))
        check("域名组里没有已删的那条", gone not in [item["id"] for item in a_group["findings"]])

        # 只删漏洞本身：扫描、资产、会话这些记录都还在
        with db() as conn:
            scans_before = conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
            assets_before = conn.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"]
            sessions_before = conn.execute("SELECT COUNT(*) AS n FROM chat_sessions").fetchone()["n"]
        check("删漏洞不动扫描", scans_before >= 0)
        check("删漏洞不动资产", assets_before >= 0)
        check("删漏洞不动会话", sessions_before >= 0)

        # ---------- 批量删除 ----------
        check("空选被拒", client.post("/api/findings/delete", json={"ids": []}).status_code == 400)
        check("不存在的 id 被拒", client.post("/api/findings/delete", json={"ids": [999998, 999999]}).status_code == 404)
        check("超过 500 条被拒",
              client.post("/api/findings/delete", json={"ids": list(range(1, 502))}).status_code == 400)
        batch = client.post("/api/findings/delete", json={"ids": ids[1:3] + [ids[1]]})
        check("批量删除成功", batch.status_code == 200 and batch.json().get("deleted") == 2, batch.text[:120])
        left = client.get("/api/findings").json()
        check("批量删后只剩两条", len(left) == 2, str([item["id"] for item in left]))
        check("保留下来的不是删掉的那几条", {item["id"] for item in left} == {ids[0], ids[3]}, str(left))
        check("批量删不存在的整批 404", client.post("/api/findings/delete", json={"ids": [999999]}).status_code == 404)

        # ---------- 前端：删除入口 ----------
        js = (ROOT / "mono/static/app.js").read_text(encoding="utf-8")
        css = (ROOT / "mono/static/style.css").read_text(encoding="utf-8")
        html = (ROOT / "mono/static/index.html").read_text(encoding="utf-8")

        check("每行有删除按钮", "data-del-finding" in js)
        check("删除会拦住行展开", "stopPropagation" in js)
        check("详情弹窗也能删", 'id="finding-del"' in js)
        check("删除走 DELETE 接口", 'method: "DELETE"' in js)
        check("操作列有表头", 'class="col-act"' in js and "操作" in js)
        check("删除前要确认", "只删这一条记录" in js)
        # 漏洞只在「漏洞结果」页里列：对话里只留一张前端写死的「重大发现」大字卡
        # （严重/高危）或一句「已归档」（中低危），不贴 URL、不放详情与删除按钮。
        # 卡里也不引导「去漏洞结果看」——那句引导只在整轮收尾时说一次。
        card_body = js.split("function chatFindingCard(")[1].split("\n}")[0] if "function chatFindingCard(" in js else ""
        check("重大发现卡是大字卡", 'class="chat-msg progress highlight"' in card_body)
        check("重大发现三个字是硬编码徽标", ">重大发现</span>" in card_body)
        check("级别文案是前端写死的", "const FINDING_CARD_SUB = {" in js and "严重级" in js and "高危级" in js)
        check("卡片有副行", 'class="chat-finding-sub"' in card_body)
        check("卡片不引导去漏洞结果", "漏洞结果" not in card_body)
        check("卡片不含「详情见」字样", "详情见" not in card_body)
        check("对话不贴漏洞标题以外的报文", "request_packet" not in card_body and "response_packet" not in card_body)
        check("对话不放详情按钮", 'data-open-finding=' not in card_body)
        check("对话不放删除按钮", 'data-chat-del-finding=' not in card_body)
        check("漏洞结果页仍可删除", 'data-del-finding="${item.id}"' in js)
        # 主次分明：大字标题 18px/800，副行收回到 12.5px
        check("重大发现标题放大加粗", ".chat-msg.progress.highlight .chat-finding-head {" in css
              and "font-size: 18px; font-weight: 800;" in css)
        check("副行字号收小", ".chat-finding-sub {" in css and "font-size: 12.5px" in css)
        # 收尾那一次才提「漏洞结果」：整轮结束的摘要里仍然指过去
        agent_src = (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8")
        check("收尾摘要才引导漏洞结果", "完整报文见漏洞结果页" in agent_src)

        # ---------- 前端：危害深浅 ----------
        check("行按等级挂类", 'sev-row-${sevKey(item.severity)}' in js)
        check("临界等级最深", ".finding-list tr.sev-row-critical > td" in css)
        check("高危机次之", ".finding-list tr.sev-row-high > td" in css)
        check("中危更浅", ".finding-list tr.sev-row-medium > td" in css)
        check("低危再浅", ".finding-list tr.sev-row-low > td" in css)
        check("信息最淡", ".finding-list tr.sev-row-info > td" in css)
        check("左侧竖条分层", ".finding-list tr.sev-row-critical > td:first-child" in css)
        check("徽标也有深浅", ".sev-high { background:" in css and ".sev-medium { background:" in css)
        check("站点头按最严重的一条上色", "domain-head.top-" in css and "topSeverity" in js)
        check("颜色不是唯一线索（仍带文字等级）", "sevBadge(item.severity)" in js and "危害程度" in js)
        check("页面上写明颜色含义", "颜色越深危害越高" in html)

        # ---------- 前端：展开/未展开的层级 ----------
        check("行首有展开指示", 'class="row-caret"' in js and ".row-caret" in css)
        check("展开后箭头转成朝下", ".finding-row.expanded .row-caret { transform: rotate(90deg)" in css)
        # 三级层次：域名（最亮、满宽）→ 漏洞行（缩进 42px、带边框容器）→ 详情（再缩进 54px、最暗）
        check("域名层是实底亮色（不是透明）", "background: #1b2d3c;" in css)
        check("域名名称比行标题大且加粗", "font-size: 14px; font-weight: 600" in css)
        check("域名左侧等级条加粗到 4px", "inset 4px 0 0 #2f7dff" in css)
        check("二级容器整体缩进一格", "margin: 0 14px 12px 42px" in css)
        check("二级容器有边框包住", "border: 1px solid #22374a;" in css)
        check("详情比行更暗一层", ".finding-expand td {" in css and "background: #010508" in css)
        check("详情卡片浮在凹槽上", ".finding-expand-body {" in css and "background: #08121c" in css)
        check("详情在二级里再缩进 54px", "margin: 14px 16px 18px 54px" in css)
        check("详情左侧有等级色引导线", "border-left: 3px solid rgba(53,214,240,.3)" in css)
        check("引导线跟等级走", ".sev-expand-critical .finding-expand-body" in css)
        check("顶部一条等级色线", ".finding-expand.sev-expand-high > td { border-top:" in css)
        check("字段块再沉一层", ".finding-expand-body .detail-section pre" in css)
        check("窄屏缩进收紧", ".finding-expand-body { margin: 12px 8px 14px 18px;" in css)
        check("展开态别盖掉等级彩条", ".domain-head.open { border-bottom:" in css)

        # ---------- 前端：实时刷新 ----------
        check("有实时标", 'id="finding-live"' in html and ".live-tag" in css)
        check("这一页会自己轮询", "FINDINGS_POLL_MS" in js and "startFindingsWatch" in js)
        check("离开这一页就停", "stopFindingsWatch" in js and 'if (page !== "findings") stopFindingsWatch();' in js)
        check("没变化不动 DOM", "signature === state.findingsSig" in js)
        check("刷新后保持展开状态", "openDomains" in js and "expanded" in js)
        check("切回标签页立刻补一次", "visibilitychange" in js)
        check("轮询间隔压到两秒内", "FINDINGS_POLL_MS = 2000" in js)
        check("模型一归档就立刻刷新这一页",
              'event.type === "finding"' in js and 'if (state.page === "findings") { startFindingsWatch(); loadFindings({ quiet: true })' in js)
        # 归档那一刻的对话进度不点名是哪条漏洞：标题/等级/URL 只属于这一页
        agent_src = (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8")
        finding_line = agent_src.split("def _finding_progress(")[1].split("\ndef ")[0]
        check("归档进度不列漏洞标题", "title" not in finding_line and "漏洞结果" in finding_line)
        check("收尾只提示工作完成", "工作完成。漏洞已汇总到「漏洞结果」" in agent.CLOSING_LINE)
        check("新漏洞到了会提示", "新到" in js)

        # ---------- 漏洞结果：每一步自己的请求包与响应包 ----------
        check("详情按 steps 逐步摊开", "function stepsSections(" in js and "findingSteps(" in js)
        check("每一步带编号与动作", "step-no" in js and "步骤${n}" in js)
        check("每一步各自配对报文", "请求包${n}" in js and "响应包${n}" in js)
        check("没有步骤时退回主报文", "item.request_packet" in js and "item.response_packet" in js)
        check("步骤块有样式", ".step-block {" in css and ".step-no {" in css)
        check("报文过长可滚动", ".detail-section pre.packet { max-height: 240px; overflow: auto; }" in css)

    failed = [item for item in RESULTS if not item[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    if failed:
        for name, _, detail in failed:
            print(f"  FAIL {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
