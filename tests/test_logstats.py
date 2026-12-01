# -*- coding: utf-8 -*-
"""日志聚合：RPM / TPM / 分布。

口径固定在这里，避免面板、导出、告警各算一套：
RPM = 最近 60 秒请求数；TPM = 最近 60 秒输入+输出 token；
5/15 分钟值给的是**窗口均值**，不是另一段时间的点数。
"""

from __future__ import annotations

from relayhub.gateway import logstats

NOW = 1_700_000_000.0


def _e(ts: float, *, tokens_in=10, tokens_out=10, ok=True, model="m", token="t1", cost=1):
    return {"ts": ts, "ok": ok, "model": model, "token": token,
            "tokens_in": tokens_in, "tokens_out": tokens_out, "cost": cost}


def test_rpm_and_tpm_use_last_60s() -> None:
    rows = [
        _e(NOW - 10), _e(NOW - 30), _e(NOW - 59),
        _e(NOW - 61), _e(NOW - 120),                 # 60 秒外
    ]
    out = logstats.summarize(rows, now=NOW, minutes=60)
    assert out["rpm"] == 3 and out["tpm"] == 60        # 3 次 × 20 token


def test_window_averages_not_sums() -> None:
    # 10 次在 30 秒前（进 5 分钟窗口），5 次在 400 秒前（只进 15 分钟窗口）
    rows = [_e(NOW - 30)] * 10 + [_e(NOW - 400)] * 5
    out = logstats.summarize(rows, now=NOW, minutes=60)
    # 5 分钟内 10 次 → 均值 2.0/分钟；15 分钟内 15 次 → 1.0/分钟
    assert out["rpm_5m"] == 2.0
    assert out["rpm_15m"] == 1.0


def test_fail_rate_and_breakdown() -> None:
    rows = [
        _e(NOW - 5, ok=False, model="a", token="t1", tokens_in=100, tokens_out=0),
        _e(NOW - 6, model="a", token="t1"),
        _e(NOW - 7, model="b", token="t2"),
    ]
    out = logstats.summarize(rows, now=NOW)
    assert out["requests"] == 3 and out["failed"] == 1
    assert out["fail_rate"] == round(1 / 3, 4)
    assert out["by_model"][0]["name"] == "a" and out["by_model"][0]["tokens"] == 120
    assert out["by_token"][0]["name"] == "t1"


def test_timeline_buckets_by_minute_without_filling_gaps() -> None:
    rows = [_e(NOW - 5), _e(NOW - 65)]
    out = logstats.summarize(rows, now=NOW)
    minutes = [row["ts"] for row in out["timeline"]]
    assert minutes == sorted(minutes) and len(minutes) == 2   # 不做补零


def test_empty_window_is_zero_not_error() -> None:
    out = logstats.summarize([], now=NOW)
    assert out["rpm"] == 0 and out["fail_rate"] == 0.0 and out["by_model"] == []
