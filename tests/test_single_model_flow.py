"""单模型场景与清理逻辑的回归测试。

覆盖三件事：
1. 只有一个可用模型时，双栏草稿态只摆一栏、自动建组只建一栏（不再把同一模型塞两栏）；
2. 全新会话第一轮不再显示「承上：已验 0/N 项能力，已归档 N 条漏洞」，且已归档漏洞按本会话碰过的域名认领；
3. 删会话 / 删协同组时把 chat_domains / chat_auto_stop / coverage_marks 等附属行一起清掉。

用法：
    python tests/test_single_model_flow.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-single-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from mono.db import db, init_db, now_iso  # noqa: E402
import mono.engine.agent as agent  # noqa: E402
from mono.engine.capabilities import save_enabled  # noqa: E402
from mono.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def new_session(title: str = "t") -> int:
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO chat_sessions (title, username, created_at, updated_at) VALUES (?,?,?,?)",
            (title, "admin", now_iso(), now_iso()),
        )
        return int(cur.lastrowid)


def say(session_id: int, text: str, role: str = "user") -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO chat_messages (session_id, role, content, created_at) VALUES (?,?,?,?)",
            (session_id, role, text, now_iso()),
        )


def add_finding(target: str, title: str) -> None:
    with db() as conn:
        conn.execute(
            """INSERT INTO findings (scan_id, target, title, severity, category, source, description,
                                     evidence, status, created_at, url, request_packet, response_packet, dedupe_key)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (0, target, title, "high", "unauthorized", "manual", "desc", "",
             "open", now_iso(), f"{target}/api/x", "", "", f"{target}|{title}|{now_iso()}|{len(RESULTS)}"),
        )


def add_domain(session_id: int, host: str) -> None:
    with db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO chat_domains (session_id, host, at, kind) VALUES (?,?,?,?)",
            (session_id, host, now_iso(), "packet"),
        )


def test_source_marks() -> None:
    duo = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
    agent_src = (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8")
    chat_src = (ROOT / "mono/api/chat.py").read_text(encoding="utf-8")

    check("单模型草稿只摆一栏", 'DUO.keys = one ? ["a"] : ["a", "b"];' in duo)
    check("单模型草稿隐藏第二栏", 'boxB.classList.toggle("hidden", one);' in duo)
    check("自动建组不读不存在的栏位", 'let b = keys.includes("b") ?' in duo)
    check("单模型自动建组不建重复栏", 'if (b && b === a && duoReadyProviders().length <= 1) b = "";' in duo)
    check("草稿重建缺失的栏位", 'DUO.keys.forEach((key) => duoEnsureLaneDom(key));' in duo)

    check("按会话认领漏洞的辅助函数", "def _session_finding_rows(" in agent_src)
    check("全新会话不出承上", "if not done_steps and not focus:" in agent_src)
    check("承上摘要按会话取漏洞", "findings = _session_finding_rows(session_id, 40)" in agent_src)
    check("工作摘要按会话取漏洞", "findings = _session_finding_rows(session_id, 12)" in agent_src)
    check("界面版承上按会话计数", "found = len(_session_finding_rows(session_id, 10000))" in agent_src)

    check("删除会话清理附属表", "def _purge_session_side_rows(" in chat_src)
    check("删会话时调用清理", '        conn.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))\n        _purge_session_side_rows(conn, session_id)' in chat_src)
    check("删协同组时调用清理", "            _purge_session_side_rows(conn, int(session_id))" in chat_src)


def test_fresh_session_brief() -> None:
    save_enabled(["unauthorized", "sqli_char"])
    add_finding("http://other.example", "别的站点的旧漏洞")

    fresh = new_session("fresh")
    check("全新会话不显示承上", agent._round_brief_line(fresh) == "", agent._round_brief_line(fresh))
    brief = agent._round_brief(fresh)
    check("全新会话的承上不说已归档", "已归档漏洞：还没有" in brief, brief[:200])
    check("全新会话的承上不列别的站点漏洞", "别的站点的旧漏洞" not in brief, brief[:200])


def test_session_scoped_findings() -> None:
    save_enabled(["unauthorized", "sqli_char"])
    sid = new_session("scoped")
    say(sid, "开始测 shop.example", "user")
    say(sid, "已确认首页可访问，接下来看接口", "progress")
    add_domain(sid, "shop.example:8080")

    add_finding("http://other.example", "别的站点的旧漏洞")
    add_finding("http://shop.example:8080", "本会话站点的新漏洞")

    rows = agent._session_finding_rows(sid)
    titles = [str(r["title"]) for r in rows]
    check("按本会话域名认领漏洞", "本会话站点的新漏洞" in titles, titles)
    check("不混入别的站点漏洞", "别的站点的旧漏洞" not in titles, titles)

    line = agent._round_brief_line(sid)
    check("有进度后显示承上", line.startswith("承上："), line)
    check("承上只数本会话相关漏洞", "已归档 1 条漏洞" in line, line)
    brief = agent._round_brief(sid)
    check("承上摘要只列本会话相关漏洞", "本会话站点的新漏洞" in brief and "别的站点的旧漏洞" not in brief, brief[:300])

    # 有进度但还没记过域名：退回全表（保持老行为）
    sid2 = new_session("no-domain")
    say(sid2, "开始", "user")
    say(sid2, "已确认首页可访问", "progress")
    rows2 = agent._session_finding_rows(sid2)
    check("没记过域名时有进度则退回全表", len(rows2) >= 1, len(rows2))


def test_delete_purges_side_rows() -> None:
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        check("登录成功", login.status_code == 200, login.text[:120])
        client.post("/api/auth/disclaimer")
        sid = client.post("/api/chat/sessions", json={"title": "待删会话"}).json().get("id")
        check("建会话成功", bool(sid), sid)
        if sid:
            add_domain(sid, "purge.example")
            with db() as conn:
                conn.execute(
                    "INSERT INTO coverage_marks (session_id, cap_key, status, created_at, updated_at) VALUES (?,?,?,?,?)",
                    (sid, "unauthorized", "done", now_iso(), now_iso()),
                )
                conn.execute(
                    "INSERT INTO chat_auto_stop (session_id, at, reason) VALUES (?,?,?)",
                    (sid, now_iso(), "测试"),
                )
                conn.execute(
                    "INSERT INTO chat_grants (session_id, signature, scope, created_at) VALUES (?,?,?,?)",
                    (sid, "sig", "scope", now_iso()),
                )
            res = client.delete(f"/api/chat/sessions/{sid}")
            check("删除会话返回 200", res.status_code == 200, res.text[:120])
            with db() as conn:
                left = {
                    t: conn.execute(f"SELECT COUNT(*) AS c FROM {t} WHERE session_id=?", (sid,)).fetchone()["c"]
                    for t in ("chat_domains", "chat_auto_stop", "coverage_marks", "chat_grants", "chat_actions", "chat_choices")
                }
            check("删除会话后附属行全清", all(v == 0 for v in left.values()), left)


def main() -> int:
    init_db()
    test_source_marks()
    test_fresh_session_brief()
    test_session_scoped_findings()
    test_delete_purges_side_rows()
    failed = [r for r in RESULTS if not r[1]]
    print()
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
