"""一键跑完所有回归测试。

用法：
    python tests/run_all.py
任意一组失败则退出码非 0。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES = [
    ("智能工作循环", "tests/test_agent_flow.py"),
    ("读懂指令再动手", "tests/test_intent_routing.py"),
    ("设置项是否真的生效", "tests/test_settings_effect.py"),
    ("泄露门槛与提问导航", "tests/test_leak_and_outline.py"),
    ("工具层冒烟", "tests/test_tools_smoke.py"),
    ("资产监管与 K7so工具", "tests/test_asset_kits.py"),
    ("步骤看门狗与能力方块", "tests/test_watchdog.py"),
    ("承上摘要与自定义模型", "tests/test_round_brief.py"),
    ("首次启动不写死口令", "tests/test_first_run.py"),
    ("接口层冒烟", "tests/test_api_smoke.py"),
    ("SSE 事件投递不丢事件", "tests/test_sse_stream.py"),
    ("前端版本号不会被旧缓存卡住", "tests/test_frontend_build.py"),
    ("API 中心多条并存", "tests/test_api_center.py"),
    ("记忆联调（按记忆干活）", "tests/test_memory_worker.py"),
    ("双模型协同", "tests/test_duo_pairs.py"),
    ("A/B 情报实时共享", "tests/test_intel_sharing.py"),
    ("多模型分组与情报出处", "tests/test_duo_groups.py"),
    ("组与组之间互不打扰", "tests/test_duo_isolation.py"),
    ("被打断的自动继续能接回来", "tests/test_resume_after_restart.py"),
    ("栏头域名重启后还认得", "tests/test_domain_memory.py"),
    ("漏洞结果删除与分层", "tests/test_findings_manage.py"),
    ("进度不重复播报", "tests/test_progress_dup.py"),
    ("对话上限自动清理", "tests/test_chat_retention.py"),
    ("情报旁路预判（干活时同时读）", "tests/test_intel_sidecar.py"),
    ("一步多动作并发提速", "tests/test_parallel_speed.py"),
    ("测试流量无痕", "tests/test_no_trace.py"),
    ("WAF 节奏与载荷特征", "tests/test_waf_pacing.py"),
    ("模型记忆空间", "tests/test_memory_spaces.py"),
    ("界面不再一直刷新", "tests/test_refresh_guard.py"),
    ("参数校验与宽松数字入参", "tests/test_lenient_inputs.py"),
    ("完成后不空转与上翻不回弹", "tests/test_quiet_chat.py"),
    ("记忆当大脑知识用与深度思考", "tests/test_memory_brain.py"),
    ("受控记忆写入", "tests/test_memory_write.py"),
    ("单模型双栏与承上清理", "tests/test_single_model_flow.py"),
]


def main() -> int:
    failed = []
    for name, path in CASES:
        print("=" * 66)
        print(f"▶ {name}  ({path})")
        print("=" * 66)
        proc = subprocess.run([sys.executable, str(ROOT / path)], cwd=ROOT)
        if proc.returncode != 0:
            failed.append(name)
        print()

    print("=" * 66)
    if failed:
        print("失败：" + "、".join(failed))
        return 1
    print("全部测试通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
