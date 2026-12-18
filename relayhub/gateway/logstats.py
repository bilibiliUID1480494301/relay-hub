"""请求日志的聚合视图：RPM / TPM / 分布。

为什么单独一层：日志明细（reqlog）是为"逐笔查"设计的，抓 300 条看
RPM 只能靠数；而面板要的是"现在多快、谁在占、打到哪个模型"。

三个口径写死在这里，避免各处各算一套：

* **RPM** = 最近 60 秒的请求数；`rpm_5m` / `rpm_15m` 是窗口均值（更平滑）；
* **TPM** = 最近 60 秒的输入 + 输出 token；同上给 5/15 分钟均值；
* **失败率** = 窗口内 `ok=False` 的占比（含 4xx/5xx 与流中断）。
"""

from __future__ import annotations

import time
from typing import Any, Iterable

WINDOWS = (60, 300, 900)


def _tokens(entry: dict[str, Any]) -> int:
    return int(entry.get("tokens_in") or 0) + int(entry.get("tokens_out") or 0)


def summarize(rows: Iterable[dict[str, Any]], *, now: float | None = None,
              minutes: int = 60, top: int = 8) -> dict[str, Any]:
    stamp = time.time() if now is None else now
    entries = [e for e in rows if isinstance(e, dict)]
    horizon = stamp - minutes * 60
    window = [e for e in entries if float(e.get("ts") or 0) >= horizon]

    def rate(seconds: int) -> tuple[int, int]:
        since = stamp - seconds
        hits = [e for e in window if float(e.get("ts") or 0) >= since]
        return len(hits), sum(_tokens(e) for e in hits)

    rpm_1m, tpm_1m = rate(60)
    rpm_5m, tpm_5m = rate(300)
    rpm_15m, tpm_15m = rate(900)

    ok = sum(1 for e in window if e.get("ok"))
    # 客户端自己断开（cancelled）不算失败：失败率统计的是网关/上游问题，
    # 客户端超时或取消不能把错误率打满（12-16 线上误报的教训）。
    cancelled = sum(1 for e in window if e.get("cancelled") and not e.get("ok"))
    failed = len(window) - ok - cancelled
    tokens_in = sum(int(e.get("tokens_in") or 0) for e in window)
    tokens_out = sum(int(e.get("tokens_out") or 0) for e in window)
    cost = sum(int(e.get("cost") or 0) for e in window)
    cache_read = sum(int(e.get("cache_read") or 0) for e in window)

    def group(key: str) -> list[dict[str, Any]]:
        table: dict[str, dict[str, Any]] = {}
        for entry in window:
            name = str(entry.get(key) or "")
            if not name:
                continue
            row = table.setdefault(name, {"name": name, "requests": 0, "tokens": 0,
                                          "cost": 0, "failed": 0})
            row["requests"] += 1
            row["tokens"] += _tokens(entry)
            row["cost"] += int(entry.get("cost") or 0)
            if not entry.get("ok") and not entry.get("cancelled"):
                row["failed"] += 1
        return sorted(table.values(), key=lambda r: r["tokens"], reverse=True)[:top]

    # 每分钟时间线（供前端画柱状）：只给窗口内，不做补零——没请求的分钟
    # 与"数据缺失"在前端应当能区分开
    buckets: dict[int, dict[str, int]] = {}
    for entry in window:
        minute = int(float(entry.get("ts") or 0) // 60)
        row = buckets.setdefault(minute, {"ts": minute * 60, "requests": 0, "tokens": 0})
        row["requests"] += 1
        row["tokens"] += _tokens(entry)

    return {
        "window_minutes": minutes,
        "generated_at": round(stamp, 3),
        "rpm": rpm_1m,
        "tpm": tpm_1m,
        "rpm_5m": round(rpm_5m / 5, 1),
        "tpm_5m": round(tpm_5m / 5, 1),
        "rpm_15m": round(rpm_15m / 15, 1),
        "tpm_15m": round(tpm_15m / 15, 1),
        "requests": len(window),
        "ok": ok,
        "failed": failed,
        "cancelled": cancelled,
        "fail_rate": round(failed / len(window), 4) if window else 0.0,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cache_read": cache_read,
        "cost": cost,
        "by_model": group("model"),
        "by_token": group("token"),
        "timeline": sorted(buckets.values(), key=lambda r: r["ts"]),
    }
