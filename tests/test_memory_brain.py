"""预览回归：把记忆目录当成自己的大脑知识随时取用，并提醒自己深度思考。

用法：
    python tests/test_memory_brain.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mono.engine import agent  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    prompt = agent.SYSTEM_PROMPT
    agent_src = read("mono/engine/agent.py")
    pairs_src = read("mono/engine/pairs.py")

    # 一、记忆目录 = 自己的大脑知识，随时取用，不等用户提醒
    check("主提示写明记忆目录是大脑知识库", "记忆目录是你自己的大脑知识库，不是外挂资料，随时拿用" in prompt)
    check("主提示要求不等提醒主动读", "不要等用户提醒才去读" in prompt)
    check("主提示要求每轮取来用", "每一轮开工、做判断、写方案、回答偏好与约定类问题之前，都先把它当成自己脑子里的知识取来用" in prompt)
    check("主提示仍保留记忆读全规则", "记忆必须读全" in prompt and "has_more=false" in prompt)
    check("主提示要求读完内化", "读完要把它内化成自己的判断依据" in prompt)
    check("可用能力一句也点明大脑知识", "用户级记忆目录是你自己的大脑知识，随时取用" in prompt)
    check("主提示写明 write_memory 受控写回", "write_memory 受控写回" in prompt and "默认追加（mode=append）不破坏已有内容" in prompt)

    # 二、深度思考：每轮自提醒 + 固定的自我追问
    check("规则 1 先提醒自己深度思考", "先想清楚再动手——把「提醒自己深度思考」当成每轮开工的第一件事" in prompt)
    check("规则 1 先查记忆再动手", "记忆目录里有没有相关的偏好与历史结论" in prompt)
    check("新增规则 34 深度思考", "\n34. **学会自己提醒自己深度思考：不机械执行、不轻易下结论。**" in prompt)
    check("规则 34 有四个自问", all(x in prompt for x in ("① 我现在要证明或交付的到底是什么", "② 我依据的是证据还是猜测", "③ 下一步哪个动作信息量最大", "④ 这次失败是不是说明思路错了")))
    check("规则 34 收尾前再反问", "收尾前再提醒自己一次：三个方向真的都看过了吗，结论都有证据吗" in prompt)

    # 三、每轮上下文消息都带提醒（不只第一轮）
    ctx = agent._context_message()
    check("每轮上下文提醒深度思考", "每轮动手前先提醒自己深度思考" in ctx, ctx[:200])
    check("每轮上下文提醒先取用记忆", "记忆目录（你的大脑知识）里相关的偏好与结论取来用" in ctx, ctx[:200])

    # 四、目录上下文与工具描述
    check("目录上下文写明大脑知识", "记忆目录是你自己的大脑知识（长期记忆），不是可选参考" in agent_src)
    check("目录上下文要求先读再动手", "先 read_memory / search_memory 再回答或动手，不必等用户提到「记忆」" in agent_src)
    check("预载段标成大脑知识", "你的大脑知识 / 用户级记忆（预载前" in agent_src)
    check("预载段仍含用户级记忆字样", "用户级记忆" in agent_src)
    specs = {item["function"]["name"]: item["function"].get("description", "") for item in agent.TOOL_SPECS}
    check("read_memory 描述写明大脑知识", "大脑知识" in specs.get("read_memory", "") and "随时调用" in specs.get("read_memory", ""))
    check("search_memory 描述写明大脑知识", "大脑知识" in specs.get("search_memory", ""))
    check("list_dir 描述写明大脑知识", "大脑知识" in specs.get("list_dir", ""))

    # 五、双栏记忆空间提示也同步
    check("双栏多模型提示写明大脑知识", "记忆空间就是你自己的大脑知识（长期记忆），随时取用、不必等用户提醒" in pairs_src)
    check("双栏单模型提示写明大脑知识", "这是你自己的大脑知识（长期记忆），做判断前先取来用，不必等用户提醒" in pairs_src)

    failed = [item for item in RESULTS if not item[1]]
    print()
    print("=" * 60)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
