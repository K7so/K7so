"""API 中心：加一条就是一条，旧的不会被覆盖，智能工作里能选到每一条。

用法：
    python tests/test_api_center.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-api-center-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from mono.connectors import load_connector  # noqa: E402
from mono.engine import agent as engine_agent  # noqa: E402
from mono.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def rows_by_key(client: TestClient) -> dict[str, dict]:
    return {item["key"]: item for item in client.get("/api/connectors").json()}


def add(client: TestClient, **payload):
    return client.post("/api/connectors", json=payload)


def main() -> int:
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        check("能登录", login.status_code == 200, str(login.status_code))

        catalog = rows_by_key(client)
        check("目录里的类型都在", catalog["deepseek"]["kind"] == "deepseek")
        check("空壳不占「已添加」的位置", not catalog["deepseek"]["saved"])

        # ---------- 第一次添加：复用目录里的空壳 ----------
        first = add(client, kind="deepseek", secret="sk-first-key-0001",
                    config={"model": "deepseek-chat"})
        check("第一次添加成功", first.status_code == 200, first.text[:120])
        one = first.json()
        check("第一条沿用目录里的 key", one["key"] == "deepseek", one["key"])
        check("添加后进已添加列表", bool(one["saved"]) and bool(one["configured"]))
        check("密钥只回掩码", "sk-first-key-0001" not in first.text and bool(one["secret_masked"]))

        # ---------- 第二次添加：另起一条，不覆盖 ----------
        second = add(client, kind="deepseek", name="备用 DeepSeek", secret="sk-second-key-0002",
                     config={"model": "deepseek-reasoner"})
        check("第二次添加是新的一条", second.json()["key"] == "deepseek-2", second.json()["key"])
        check("新的一条用自己填的名字", second.json()["name"] == "备用 DeepSeek")

        listed = rows_by_key(client)
        check("旧的那条没被覆盖", listed["deepseek"]["config"]["model"] == "deepseek-chat")
        check("新的那条各是各的", listed["deepseek-2"]["config"]["model"] == "deepseek-reasoner")
        check("两条都在列表里", bool(listed["deepseek"]["saved"]) and bool(listed["deepseek-2"]["saved"]))

        third = add(client, kind="deepseek", secret="sk-third-key-0003",
                    config={"model": "deepseek-chat"})
        check("第三条自动编号", third.json()["key"] == "deepseek-3", third.json()["key"])
        check("没填名字就带序号", "#3" in third.json()["name"], third.json()["name"])

        # ---------- 适配器按 kind 认，不按 key ----------
        check("实例名也能取到适配器", load_connector("deepseek-2") is not None)
        check("适配器认的是类型", type(load_connector("deepseek-2")).__name__ == "DeepSeekConnector")

        # ---------- 智能工作能选到每一条 ----------
        status_api = client.get("/api/chat/status").json()
        keys = [item["key"] for item in status_api["providers"]]
        check("模型下拉列出每一条", {"deepseek", "deepseek-2", "deepseek-3"} <= set(keys), str(keys))
        names = [item["name"] for item in status_api["providers"] if item["key"].startswith("deepseek")]
        check("三条在下拉里分得清", len(set(names)) == 3, str(names))
        check("下拉里带模型名", all(item["model"] for item in status_api["providers"]))

        # ---------- 删除一条：只消失这一条 ----------
        gone = client.delete("/api/connectors/deepseek-2")
        check("删除返回成功", gone.status_code == 200)
        listed = rows_by_key(client)
        check("删掉的那条彻底不在", "deepseek-2" not in listed)
        check("其它条目不受影响", bool(listed["deepseek"]["saved"]) and bool(listed["deepseek-3"]["saved"]))
        check("删完取不到适配器", load_connector("deepseek-2") is None)

        # ---------- 删首条：退回空壳，再加一条能复用 ----------
        client.delete("/api/connectors/deepseek")
        listed = rows_by_key(client)
        check("删首条后不再显示", not listed["deepseek"]["saved"] and not listed["deepseek"]["configured"])
        again = add(client, kind="deepseek", secret="sk-again-key-0004",
                    config={"model": "deepseek-chat"})
        check("再加一条复用空壳", again.json()["key"] == "deepseek", again.json()["key"])

        # ---------- 校验 ----------
        check("没有这种类型就拒绝", add(client, kind="nope").status_code == 404)
        check("缺 KEY 就拒绝",
              add(client, kind="anthropic", config={"model": "claude"}).status_code == 400)
        bad_custom = add(client, kind="custom", config={"model": "x"})
        check("自定义模型缺地址就拒绝", bad_custom.status_code == 400)
        check("拒绝时说清缺什么", "Base URL" in str(bad_custom.json().get("detail", "")))

        # ---------- 自定义模型：两条不同网关并存 ----------
        c1 = add(client, kind="custom", name="内网网关A", base_url="http://10.0.0.5:8000/v1",
                 config={"model": "qwen2.5-72b"})
        c2 = add(client, kind="custom", name="内网网关B", base_url="http://10.0.0.6:8000/v1",
                 config={"model": "glm-4"})
        check("自定义模型也能加多条", c1.status_code == 200 and c2.status_code == 200)
        check("两条自定义不互相覆盖",
              c1.json()["key"] != c2.json()["key"]
              and c1.json()["base_url"].endswith("10.0.0.5:8000/v1"))
        check("免密钥的条目也留在列表里", bool(c1.json()["saved"]))

        # ---------- 默认模型：目录里那条空着时，退到还在用的实例 ----------
        client.delete("/api/connectors/deepseek")
        picked = engine_agent.pick_llm()
        check("默认模型退到还在用的实例", picked is not None, "没有可用模型")
        if picked:
            check("挑中的是实例而不是空壳", picked.row["key"] == "deepseek-3", picked.row["key"])

    # ---------- 界面：只有添加，删除才消失 ----------
    html = (ROOT / "mono/static/index.html").read_text(encoding="utf-8")
    apps = (ROOT / "mono/static/app.js").read_text(encoding="utf-8")
    duo = (ROOT / "mono/static/duo.js").read_text(encoding="utf-8")
    api_src = (ROOT / "mono/api/connectors.py").read_text(encoding="utf-8")

    check("表单只有添加按钮", 'id="llm-add"' in html and 'id="llm-save"' not in html)
    check("面板标题就叫添加 API", "添加 API" in html and "已添加的 API" in html)
    check("写明旧的不会被覆盖", "旧的不会被覆盖" in html)
    check("点添加走 POST", 'api("/api/connectors", { method: "POST", body })' in apps)
    check("加完清空 KEY 输入框", '$("#llm-key").value = "";' in apps)
    check("类型下拉按 kind 去重", "function llmKinds(" in apps and "item.kind || item.key" in apps)
    check("列表每条都能删", 'data-llm-remove' in apps and ">删除</button>" in apps)
    check("删除前说清后果", "删除后它就从列表里消失" in apps)
    check("列表小字显示类型", "item.kind_name || item.vendor" in apps)
    check("添加接口按 kind 校验", "meta = CATALOG_BY_KEY.get(kind)" in api_src)
    check("实例 key 自动编号", "_next_key(conn, kind)" in api_src and 'f"{kind}-{n}"' in api_src)
    check("同类型可多条写进注释", "同一类型可以有多条" in api_src)
    check("免密钥类型按 kind 判断", 'kind = str(row.get("kind") or row["key"])' in
          (ROOT / "mono/engine/agent.py").read_text(encoding="utf-8"))
    check("智能工作按每一条列", "provider.key" in apps and "item.key" in duo)

    failed = [item for item in RESULTS if not item[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    for name, _, detail in failed:
        print(f"  FAILED: {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
