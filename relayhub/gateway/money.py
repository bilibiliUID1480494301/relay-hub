"""金额计算：统一用 Decimal，精确到 9 位小数。

为什么不用 float：`0.1 + 0.2` 在二进制里不精确，累加几千次之后账单会差出
可观测的量。金额一律 `Decimal(str(x))` 进来、`quantize(1E-9)` 出去。

为什么是 9 位：单页 OCR 成本约 0.0015 元，按百万分之一元记账都会剩 6 位小数；
留到 9 位是为了让 TTS 这类按字符计价的场景也能精确到单个字
（0.3 元/千字符 → 0.0003 元/字符），且不产生累积误差。
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

# 9 位小数
QUANT = Decimal("0.000000001")
ZERO = Decimal("0")


def d(value: object) -> Decimal:
    """安全转 Decimal：走 str 中转，避免 0.1 在二进制下的尾差。"""
    if isinstance(value, Decimal):
        return value
    if value is None:
        return ZERO
    try:
        return Decimal(str(value))
    except Exception:  # noqa: BLE001 - 非法输入按 0 处理，账单不该因脏数据崩
        return ZERO


def q9(value: object) -> Decimal:
    """量化到 9 位小数（四舍五入）。"""
    return d(value).quantize(QUANT, rounding=ROUND_HALF_UP)


def fmt9(value: object) -> str:
    """固定 9 位小数的字符串，落盘用——避免 JSON 浮点把尾零吃掉。"""
    return format(q9(value), "f")


def num(value: object) -> float:
    """给 JSON 用的数值形态。精度已由 q9 保证，这里只是表示层。"""
    return float(q9(value))
