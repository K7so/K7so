"""对话上限：一个会话攒够量之后，最早的记录自动清掉，不提示、不影响别的会话。

覆盖：
1. 写到上限之上，只留最近 CHAT_KEEP_MESSAGES 条，最新的一条一定还在；
2. 清的是本会话的最早记录，别的会话一条不少；
3. 老库（升级前已经攒了几百条）在启动时清到上限，不用等下一次发言；
4. 各角色一视同仁（用户发言、AI 正文、进展、漏洞卡都算在窗口里）；
5. 模型上下文取到的仍然是最近 40 条，清理不影响它读到的内容。

用法：
    python tests/test_chat_retention.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="mono-retention-")
os.environ["MONO_DATA_DIR"] = TMP
os.environ["K7so_ADMIN_PASSWORD"] = "retention-test-pass"
sys.path.insert(0, str(ROOT))

from mono.config import CHAT_KEEP_MESSAGES  # noqa: E402
from mono.db import db, init_db, now_iso  # noqa: E402
import mono.engine.agent as agent  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
KEEP = int(CHAT_KEEP_MESSAGES)


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))


def count_of(session_id: int) -> int:
    with db() as conn:
        return int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM chat_messages WHERE session_id=?", (session_id,)
            ).fetchone()["c"]
        )


def contents(session_id: int) -> list[str]:
    with db() as conn:
        return [
            row["content"]
            for row in conn.execute(
                "SELECT content FROM chat_messages WHERE session_id=? ORDER BY id", (session_id,)
            ).fetchall()
        ]


def bulk(session_id: int, total: int, prefix: str, role: str = "progress") -> None:
    """模拟一次长跑：每步都写一条进展（真实场景里最占量的就是它）。"""
    with db() as conn:
        for i in range(total):
            conn.execute(
                "INSERT INTO chat_messages (session_id, role, content, level, created_at)"
                " VALUES (?,?,?,?,?)",
                (session_id, role, f"{prefix}{i}", "step", now_iso()),
            )


def main() -> int:
    init_db()

    # 1. 超过上限的长会话：只留最近 KEEP 条
    bulk(1, KEEP + 120, "m")
    got = contents(1)
    check("超量后条数回落到上限", len(got) == KEEP, f"{len(got)} 条")
    check("最新一条留着", got[-1] == f"m{KEEP + 119}", got[-1] if got else "(空)")
    check("最早的一条已清掉", got[0] == f"m120", got[0] if got else "(空)")
    check(
        "窗口正好是最近 KEEP 条",
        got == [f"m{i}" for i in range(120, KEEP + 120)],
        f"首尾 {got[0]}..{got[-1]}",
    )

    # 2. 另一个会话不受影响
    bulk(2, 40, "other-", role="assistant")
    check("别的小会话一条不少", count_of(2) == 40, f"{count_of(2)} 条")

    # 3. 老库升级：把触发器摘掉，攒出超量数据，再 init_db 时启动清理
    with db() as conn:
        conn.execute("DROP TRIGGER IF EXISTS trg_chat_messages_trim")
    bulk(3, KEEP + 200, "old-")
    check("摘掉触发器后确实攒过头", count_of(3) == KEEP + 200, f"{count_of(3)} 条")
    init_db()
    old = contents(3)
    check("启动时清到上限", len(old) == KEEP, f"{len(old)} 条")
    check("启动清理保留最新的", old[-1] == f"old-{KEEP + 199}", old[-1] if old else "(空)")

    # 4. 触发器只有一份，重复 init 不叠加
    with db() as conn:
        triggers = conn.execute(
            "SELECT COUNT(*) AS c FROM sqlite_master WHERE type='trigger' AND name=?",
            ("trg_chat_messages_trim",),
        ).fetchone()["c"]
    init_db()
    with db() as conn:
        triggers_again = conn.execute(
            "SELECT COUNT(*) AS c FROM sqlite_master WHERE type='trigger' AND name=?",
            ("trg_chat_messages_trim",),
        ).fetchone()["c"]
    check("触发器不重复安装", triggers == 1 and triggers_again == 1, f"{triggers}/{triggers_again}")

    # 5. 各角色一起算：用户发言、AI 正文、漏洞卡都不会无限留
    with db() as conn:
        for i in range(KEEP + 60):
            role = ("user", "assistant", "progress", "finding")[i % 4]
            conn.execute(
                "INSERT INTO chat_messages (session_id, role, content, level, created_at)"
                " VALUES (?,?,?,?,?)",
                (4, role, f"mix{i}", "", now_iso()),
            )
    mix = count_of(4)
    check("混合角色同样受上限约束", mix <= KEEP + 19, f"{mix} 条")
    with db() as conn:
        last = conn.execute(
            "SELECT content FROM chat_messages WHERE session_id=4 ORDER BY id DESC LIMIT 1"
        ).fetchone()["content"]
    check("混合角色保留最新", last == f"mix{KEEP + 59}", last)

    # 6. 模型上下文不受影响：仍然取最近 40 条（只看 user/assistant，进展不算）
    history = agent._history(2)
    check("上下文取到 40 条", len(history) == 40, f"{len(history)} 条")
    check("上下文最后一句是最新的", history[-1]["content"] == "other-39", history[-1]["content"])
    check("上下文按时间正序", history[0]["content"] == "other-0", history[0]["content"])
    check(
        "上下文只含用户与 AI 正文",
        all(item["role"] in ("user", "assistant") for item in history),
        str({item["role"] for item in history}),
    )

    failed = [name for name, ok, _ in RESULTS if not ok]
    print("\n" + "=" * 56)
    print(f"共 {len(RESULTS)} 项，通过 {len(RESULTS) - len(failed)} 项，失败 {len(failed)} 项")
    if failed:
        print("失败项：" + "、".join(failed))
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
