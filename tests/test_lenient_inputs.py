"""入参校验与宽松数字解析的回归测试（v3.7.36）。

覆盖三件事：
1. 路径 / 查询里的整数参数收到非数字（域名、NaN、空串）时，返回的 detail 是
   能照着办的中文，而不是 Pydantic 的英文原文（Input should be a valid integer…）；
2. body 里编号 / 数量类字段（记忆空间、重要程度、并发 / 超时 / 间隔、报告 scan_id、
   批量删除 ids、扫描 asset_ids）收到字符串时不再整单 422，读不出的回落默认值；
3. 宽解析纯函数本身的边界行为。

用法：
    python tests/test_lenient_inputs.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-lenient-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "admin123"
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from mono.api.lenient import soft_float, soft_int, soft_ints  # noqa: E402
from mono.api.scans import ScanIn  # noqa: E402
from mono.main import app  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def no_english(text: str) -> bool:
    return "Input should be" not in text and "unable to parse" not in text and "int_parsing" not in text


def main() -> int:
    # ---------------- 1. 宽解析纯函数 ----------------
    check("soft_int 读数字字符串", soft_int("3") == 3)
    check("soft_int 读带空格的数字", soft_int("  12 ") == 12)
    check("soft_int 读浮点字符串", soft_int("3.9") == 3)
    check("soft_int 域名回落默认值", soft_int("example.com", 3) == 3)
    check("soft_int 空值回落默认值", soft_int("", 5) == 5 and soft_int(None, 5) == 5 and soft_int("   ", 5) == 5)
    check("soft_int 布尔不当数字", soft_int(True, 7) == 7 and soft_int(False, 7) == 7)
    check("soft_int 负数保留符号", soft_int("-2", 0) == -2)
    check("soft_ints 跳过非数字项", soft_ints(["1", "example.com", 2, "", None, "2"]) == [1, 2])
    check("soft_ints 单值也接住", soft_ints("7") == [7] and soft_ints(None) == [])
    check("soft_float 读小数", soft_float("0.6") == 0.6 and soft_float("abc", None) is None)
    check("soft_float 空值回落", soft_float("", 1.5) == 1.5)

    scan_in = ScanIn(asset_ids=["1", "example.com", "2", None], targets="example.com", profile="quick")
    check("ScanIn 资产编号：数字串转整数、非数字跳过", scan_in.asset_ids == [1, 2], str(scan_in.asset_ids))
    check("ScanIn 目标：单个字符串接成列表", scan_in.targets == ["example.com"], str(scan_in.targets))

    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        check("测试用账号能登录", login.status_code == 200, login.text[:120])

        # ---------------- 2. 路径 / 查询里的整数参数 ----------------
        r = client.get("/api/chat/pairs/example.com")
        detail = (r.json() if r.headers.get("content-type", "").startswith("application/json") else {}).get("detail")
        check("路径编号收到域名仍是 422", r.status_code == 422, r.text[:160])
        check("报错是中文说明而不是英文原文", isinstance(detail, str) and no_english(detail), r.text[:220])
        check("报错点名了是哪个参数", isinstance(detail, str) and "协同会话编号" in detail, r.text[:220])
        check("报错里带着收到的值", isinstance(detail, str) and "example.com" in detail, r.text[:220])
        check("报错里说明了下一步", isinstance(detail, str) and "刷新页面" in detail, r.text[:220])

        r = client.get("/api/chat/pairs/NaN")
        check("路径编号收到 NaN 也是中文说明", r.status_code == 422 and no_english(r.text) and "NaN" in r.text, r.text[:200])

        r = client.get("/api/findings/not-a-number")
        check("漏洞编号收到文字：中文说明", r.status_code == 422 and no_english(r.text) and "漏洞编号" in r.text, r.text[:200])

        r = client.get("/api/asset-modules/compare?left=example.com&right=2")
        check("对比模块：左边填了域名不再吐英文", r.status_code == 422 and no_english(r.text) and "左边模块" in r.text, r.text[:200])

        r = client.delete("/api/kits/abc")
        check("工具编号收到文字：中文说明", r.status_code == 422 and no_english(r.text) and "工具编号" in r.text, r.text[:200])

        r = client.get("/api/audit?limit=abc")
        check("查询参数 limit 收到文字：中文说明", r.status_code == 422 and no_english(r.text) and "条数上限" in r.text, r.text[:200])

        # ---------------- 3. body 里的整数字段 ----------------
        r = client.post("/api/assets", json={"target": "example.com", "criticality": "example.com"})
        check("新增资产：重要程度填文字不再 422", r.status_code in (200, 409) and no_english(r.text), r.text[:200])

        r = client.post("/api/chat/pairs", json={
            "provider_a": "", "provider_b": "",
            "memory_a": "example.com", "memory_b": "",
        })
        check("建协同组：记忆编号填文字不再 422", r.status_code == 400 and no_english(r.text), r.text[:200])
        check("建协同组的业务提示还是中文", "模型" in r.text, r.text[:200])

        r = client.put("/api/settings", json={
            "max_concurrency": "", "request_timeout": "abc", "request_gap": "0.6",
        })
        check("改设置：并发 / 超时填了文字不再 422", r.status_code == 200 and no_english(r.text), r.text[:200])
        check("改设置：合法的那一项照常保存", r.status_code == 200 and "request_gap" in r.json().get("updated", []), r.text[:200])

        r = client.post("/api/reports", json={"scan_id": "example.com"})
        check("生成报告：scan_id 填文字变业务提示（404）", r.status_code == 404 and no_english(r.text), r.text[:200])

        r = client.post("/api/findings/delete", json={"ids": ["example.com", None]})
        check(
            "批量删漏洞：ids 全是文字时不 422、给中文业务提示",
            r.status_code == 400 and no_english(r.text) and "没有选中" in r.text,
            r.text[:200],
        )

        r = client.post("/api/scans", json={"asset_ids": ["example.com"], "targets": []})
        check("建扫描：asset_ids 混进域名不再 422", r.status_code == 400 and no_english(r.text), r.text[:200])

        # ---------------- 4. 正常请求不受影响 ----------------
        r = client.get("/api/chat/pairs/99999")
        check("不存在的协同编号照旧 404 中文", r.status_code == 404 and "协同会话不存在" in r.text, r.text[:160])
        r = client.get("/api/findings/99999")
        check("不存在的漏洞编号照旧 404", r.status_code == 404, r.text[:160])

    failed = [r for r in RESULTS if not r[1]]
    print("\n" + "=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    for name, _, detail in failed:
        print(f"  FAILED: {name}  {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
