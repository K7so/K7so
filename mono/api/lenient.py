"""接口入参的宽松数字解析。

以前前端偶尔会把空值、undefined / NaN 序列化出来的 null，或者用户误填的域名、
文字传到本该是「编号 / 数量」的字段上，FastAPI / Pydantic 直接回 422，detail 是
一串英文：Input should be a valid integer, unable to parse string as an integer。
用户只看到「输入应该是一个有效的整数」，既不知道哪里错了，也不知道下一步做什么。

这里提供几个「尽量接住」的解析器：能读成数字的就读（3 / "3" / 3.0 / " 3 "），
读不出来的回落到默认值，而不是让整个请求失败。真正需要拦截的非法值由业务层
给出中文提示（例如「看着不像域名或 IP」）。
"""
from __future__ import annotations

from typing import Any


def soft_int(value: Any, default: int = 0) -> int:
    """尽力把入参读成整数：3 / "3" / 3.0 → 3；空值、域名、文字 → default。"""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return default
        return int(value)
    text = str(value).strip()
    if not text:
        return default
    try:
        return int(text)
    except ValueError:
        pass
    try:
        number = float(text)
    except ValueError:
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return int(number)


def soft_float(value: Any, default: float | None = None) -> float | None:
    """尽力把入参读成小数：8 / "0.6" → 8.0 / 0.6；读不出 → default。"""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        number = float(value)
    else:
        text = str(value).strip()
        if not text:
            return default
        try:
            number = float(text)
        except ValueError:
            return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return number


def soft_ints(value: Any) -> list[int]:
    """把列表里的每一项读成整数；读不出的项直接跳过（不因一项写错废掉整个请求）。"""
    if value is None:
        return []
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    out: list[int] = []
    for item in value:
        parsed = soft_int(item, default=0)
        if parsed and parsed not in out:
            out.append(parsed)
    return out
