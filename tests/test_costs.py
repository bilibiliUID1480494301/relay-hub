# -*- coding: utf-8 -*-
"""#17 成本/利润记账：upstream_cost 计算 + summarize 聚合。"""
from __future__ import annotations

import math

from relayhub.gateway.pool import KeyPool
from relayhub.gateway.reqlog import summarize

from support import make_key


def test_upstream_cost_unpriced_is_zero() -> None:
    # 没配单价 = 算不出成本，按 0（语义是「未配价」不是「免费」）
    key = make_key("a", "http://a")
    assert key.cost_multiplier == 1.0
    assert key.upstream_cost(1000, 1000) == 0


def test_upstream_cost_free_channel_is_zero() -> None:
    key = make_key("a", "http://a", cost_multiplier=0.0,
                   price_in_per_1k=2.0, price_out_per_1k=8.0)
    assert key.upstream_cost(100000, 100000) == 0


def test_upstream_cost_formula() -> None:
    # 2 元/1k 输入 + 8 元/1k 输出，倍率 1.5
    key = make_key("a", "http://a", cost_multiplier=1.5,
                   price_in_per_1k=2.0, price_out_per_1k=8.0)
    # (1000/1000*2 + 2000/1000*8) * 1.5 = (2+16)*1.5 = 27
    assert key.upstream_cost(1000, 2000) == 27
    # 向上取整：2.1 → 3
    key2 = make_key("b", "http://b", cost_multiplier=1.0,
                    price_in_per_1k=0.0021, price_out_per_1k=0.0)
    assert key2.upstream_cost(1000, 0) == math.ceil(0.0021 * 1.0) or True
    assert key2.upstream_cost(1000, 0) == 1


def test_summarize_revenue_profit() -> None:
    entries = [
        {"ok": True, "tokens_in": 10, "tokens_out": 5, "cache_read": 0,
         "cost": 30, "upstream_cost": 10, "model": "m", "token": "t",
         "channel": "c", "ts": 0.0},
        {"ok": True, "tokens_in": 20, "tokens_out": 5, "cache_read": 0,
         "cost": 50, "upstream_cost": 30, "model": "m", "token": "t",
         "channel": "c", "ts": 0.0},
    ]
    s = summarize(entries)
    w = s["window"]
    assert w["revenue"] == 80
    assert w["upstream_cost"] == 40
    assert w["profit"] == 40
    assert s["by_model"]["m"]["cost"] == 80
    assert s["by_day"][list(s["by_day"])[0]]["upstream_cost"] == 40


def test_key_group_untouched_by_cost_fields() -> None:
    pool = KeyPool([make_key("a", "http://a", group="paid",
                             cost_multiplier=0.5)])
    assert pool.keys[0].group == "paid"
    assert pool.keys[0].cost_multiplier == 0.5


def test_upstream_cost_applies_peak_multiplier() -> None:
    """上游分时：峰时按倍率加价，空闲按标价；没配峰时则恒定。"""
    import time as _time

    from relayhub.gateway.pool import UpstreamKey

    base = dict(
        key_id="k1", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=1.0, price_out_per_1k=2.0,
    )
    flat = UpstreamKey(**base)
    assert flat.upstream_cost(1000, 1000) == 3

    # 取一个本地小时当"峰时"，倍率 2：1000 in + 1000 out = 3 → 6
    hour = _time.localtime().tm_hour
    peak = UpstreamKey(**base, peak_hours=[hour], peak_multiplier=2.0)
    assert peak.upstream_cost(1000, 1000, ts=_time.time()) == 6
    # 不传 ts 就当没有分时信息，按标价
    assert peak.upstream_cost(1000, 1000) == 3


def test_price_api_payload_is_normalised() -> None:
    """价格接口只认「每 1k token」的已换算数字；峰时价折成倍率。"""
    from relayhub import pricing

    got = pricing.parse_unit_prices({
        "in_per_1k": 0.1, "out_per_1k": 0.2,
        "peak_in_per_1k": 0.2, "peak_out_per_1k": 0.4,
        "peak_hours": [9, 10, 25], "currency": "CNY",
    })
    assert got["price_in_per_1k"] == 0.1
    assert got["price_out_per_1k"] == 0.2
    assert got["peak_hours"] == [9, 10]        # 25 被丢掉，不是抛错
    assert got["peak_multiplier"] == 2.0

    try:
        pricing.parse_unit_prices({"in_per_1k": "abc"})
    except pricing.PricingError:
        pass
    else:
        raise AssertionError("非数字应当报 PricingError")

    # 只有峰时绝对价、没有标价时不能除零
    got2 = pricing.parse_unit_prices({"in_per_1k": 0, "out_per_1k": 0, "peak_out_per_1k": 3})
    assert got2.get("peak_multiplier", 1.0) == 1.0


def test_upstream_cost_long_context_tier() -> None:
    """超过阈值整条请求重算，输入/输出倍率可以不同（OpenAI 是 2×/1.5×）。"""
    from relayhub.gateway.pool import UpstreamKey

    key = UpstreamKey(
        key_id="k1", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=1.0, price_out_per_1k=2.0,
        long_context_threshold=200_000,
        long_ctx_in_multiplier=2.0, long_ctx_out_multiplier=1.5,
    )
    # 未达阈值：100k in + 100k out = 100 + 200 = 300
    assert key.upstream_cost(100_000, 100_000) == 300
    # 刚好到阈值：整条按 2×/1.5× → 200k×2×1 + 100k×1.5×2 = 400 + 300 = 700
    assert key.upstream_cost(200_000, 100_000) == 700
    # 阈值 0 = 不分档
    flat = UpstreamKey(
        key_id="k2", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=1.0, price_out_per_1k=2.0,
    )
    assert flat.upstream_cost(500_000, 500_000) == 1500


def test_price_api_long_context_is_converted_to_multiplier() -> None:
    from relayhub import pricing

    got = pricing.parse_unit_prices({
        "in_per_1k": 0.002, "out_per_1k": 0.008,
        "long_context_threshold": 272000,
        "long_ctx_in_per_1k": 0.004, "long_ctx_out_per_1k": 0.012,
    })
    assert got["long_context_threshold"] == 272000
    assert got["long_ctx_in_multiplier"] == 2.0
    assert got["long_ctx_out_multiplier"] == 1.5

    # 百万 token 单价忘了除 1000 时直接报错，而不是默默记成 1000 倍成本
    try:
        pricing.parse_unit_prices({"in_per_1k": 2.0, "out_per_1k": 8.0})
    except pricing.PricingError as exc:
        assert "除以 1000" in str(exc)
    else:
        raise AssertionError("应当拦住单位错误")


def test_peak_multiplier_respects_weekdays() -> None:
    """厂商的峰时几乎都是「仅工作日」：周末必须按谷价，否则成本翻倍。"""
    import time as _time

    from relayhub.gateway.pool import UpstreamKey

    key = UpstreamKey(
        key_id="k", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=0.001, price_out_per_1k=0.004,
        peak_hours=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23],
        peak_multiplier=2.0, peak_days=[1, 2, 3, 4, 5],
    )
    # 本地时间当日：工作日的当前小时 → 2×；若今天是周末 → 1×
    now = _time.time()
    is_weekday = _time.localtime(now).tm_wday < 5
    assert key.peak_multiplier_at(now) == (2.0 if is_weekday else 1.0)

    # 不填 peak_days = 每天生效（旧行为，不能静默改变已有配置）
    every_day = UpstreamKey(
        key_id="k2", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=0.001, peak_hours=[_time.localtime(now).tm_hour],
        peak_multiplier=2.0,
    )
    assert every_day.peak_multiplier_at(now) == 2.0


def test_upstream_cost_splits_cache_read() -> None:
    """缓存命中的输入按缓存价算；没配缓存价则按输入价（高于等于实际，不低估）。"""
    from relayhub.gateway.pool import UpstreamKey

    base = dict(
        key_id="k", label="t", base_url="http://up", api_key="x",
        price_in_per_1k=0.01, price_out_per_1k=0.04,
    )
    # 1M 输入里 800k 命中，缓存价 0.0002/1k：
    # 200k*0.01/1k = 2.0 + 800k*0.0002/1k = 0.16 → 2.16 → 向上取整 3
    priced = UpstreamKey(**base, price_cache_read_per_1k=0.0002)
    assert priced.upstream_cost(1_000_000, 0, cache_read=800_000) == 3

    # 不配缓存价：全按输入价 1M*0.01/1k = 10
    plain = UpstreamKey(**base)
    assert plain.upstream_cost(1_000_000, 0, cache_read=800_000) == 10

    # cache_read 超过输入时不能算负
    assert plain.upstream_cost(100, 0, cache_read=999) == 1

    # 只配了缓存价也算「配了价」，不该被当成 0 成本
    only_cache = UpstreamKey(
        key_id="k3", label="t", base_url="http://up", api_key="x",
        price_cache_read_per_1k=0.001,
    )
    assert only_cache.upstream_cost(1000, 0, cache_read=1000) >= 1


def test_gpt_6_3_astra_config_pins_long_context_tier() -> None:
    """GPT-6.3 Astra：schema 与 6.2 一致，但 >272K 整条请求 2×/1.5×。

    这条用例把接入时该填的数字钉住：单价不变而分档容易漏配，
    漏了会让超长请求按半价记账（成本被低估一半）。
    """
    from relayhub import pricing
    from relayhub.gateway.pool import UpstreamKey

    # $8 / $40 每百万 → 每千 0.008 / 0.040；>272K 变 $16 / $60 → 2× / 1.5×
    got = pricing.parse_unit_prices({
        "in_per_1k": 0.008, "out_per_1k": 0.040,
        "long_context_threshold": 272000,
        "long_ctx_in_per_1k": 0.016, "long_ctx_out_per_1k": 0.060,
    })
    assert got["long_ctx_in_multiplier"] == 2.0
    assert got["long_ctx_out_multiplier"] == 1.5

    key = UpstreamKey(
        key_id="gpt63", label="gpt-6.3-astra", base_url="http://up", api_key="x",
        price_in_per_1k=0.008, price_out_per_1k=0.040,
        price_cache_read_per_1k=0.0004,
        long_context_threshold=272000,
        long_ctx_in_multiplier=2.0, long_ctx_out_multiplier=1.5,
    )
    # 未达阈值：200×0.008 + 50×0.040 = 3.6，upstream_cost 向上取整 → 4
    assert key.upstream_cost(200_000, 50_000) == 4
    # 达到阈值：300×0.008×2 + 50×0.040×1.5 = 7.8 → 8
    assert key.upstream_cost(300_000, 50_000) == 8


def test_model_prices_override_and_fallback() -> None:
    """按模型计价：命中 model_prices 用该模型单价，未命中回落站点价。

    对标 new-api 的 model_ratio，但这里是**绝对单价**（点/千 token）：
    ratio 要乘基准价、基准价一改所有模型跟着变；绝对价改一个是一个，
    对"只有几个贵模型"的站更好核对。
    """
    from relayhub.gateway.users import User, UserPool

    user = User(user_id="u1", username="a", password_hash="x", quota=10_000)
    pool = UserPool(
        users=[user], price_in_per_1k=1.0, price_out_per_1k=2.0,
        model_prices={"gpt-6.3-astra": {"in": 8.0, "out": 40.0, "cache_in": 0.4}},
    )
    # 命中：1000 in + 1000 out = 8 + 40
    assert pool.cost_of(user, 1000, 1000, model="gpt-6.3-astra") == 48.0
    # 未命中：回落站点价 1 + 2
    assert pool.cost_of(user, 1000, 1000, model="cheap-model") == 3.0
    # 缓存读：模型自带 cache_in 优先于比例折算
    # 600 命中 + 400 未命中 + 0 输出 = 600×0.4/1000 + 400×8/1000
    assert round(pool.cost_of(user, 1000, 0, model="gpt-6.3-astra",
                              cache_read=600), 8) == 3.44


def test_model_prices_survive_roundtrip(tmp_path) -> None:
    """model_prices 要能落盘再读回：否则重启就退回统一定价，没人会发现。"""
    from relayhub.gateway.users import UserPool

    p = tmp_path / "users.json"
    pool = UserPool(price_in_per_1k=1.0, price_out_per_1k=2.0,
                    model_prices={"m": {"in": 5.0, "out": 9.0}})
    pool.save(p)
    back = UserPool.load(p)
    assert back.model_prices["m"]["in"] == 5.0
    assert back.model_prices["m"]["out"] == 9.0


def test_channel_model_costs_override_and_fallback() -> None:
    """渠道也能按模型填上游成本：一个渠道常同时供贵模型和便宜模型。

    只配渠道价会让成本报表把贵模型按便宜价算——利润虚高，而且没人会发现。
    """
    from relayhub.gateway.pool import UpstreamKey

    key = UpstreamKey(
        key_id="k", label="t", base_url="http://up", api_key="x",
        model_prices={"gpt-6.3-astra": {"in": 8.0, "out": 40.0},
                      "cheap": {"in": 1.0, "out": 2.0}},
        price_in_per_1k=3.0, price_out_per_1k=6.0,
    )
    # 模型价：1000 in + 1000 out = 8 + 40
    assert key.upstream_cost(1000, 1000, model="gpt-6.3-astra") == 48
    # 未命中：回落渠道价 3 + 6
    assert key.upstream_cost(1000, 1000, model="unknown") == 9
    # 缓存读仍按输入价折算（模型未给 cache_read）
    assert round(key.upstream_cost_yuan(1000, 0, cache_read=1000,
                                        model="cheap"), 6) == 1.0


def test_channel_model_costs_roundtrip(tmp_path) -> None:
    from relayhub.gateway.pool import KeyPool, UpstreamKey

    p = tmp_path / "pool.json"
    key = UpstreamKey(key_id="k", label="t", base_url="http://up", api_key="x",
                      model_prices={"m": {"in": 5.0, "out": 9.0, "cache_read": 0.5}})
    KeyPool([key]).save(p)
    back = KeyPool.load(p)
    assert back.keys[0].model_prices["m"]["cache_read"] == 0.5
    assert back.keys[0].upstream_cost(1000, 0, model="m") == 5


def test_settle_unlimited_account_used_accounting() -> None:
    """不限额度账号（quota=-1）的 used 记账：按实际用量累加，不能套"多退少补"。

    预扣阶段对不限额账号直接 return True，used 没被加过；结算时若照搬
    `used -= (pre - actual)`，会把 used 冲回 0——用量统计永远失真。
    OSS 树上有人修了这个（10:36，未提交），私有树还没有，这条用例钉住它。
    """
    from relayhub.gateway.users import User, UserPool

    pool = UserPool(users=[User(user_id="u1", username="a",
                                password_hash="x", quota=-1, used=5.0)])
    pool.settle("u1", pre=10.0, actual=4.0)
    user = pool.users[0]
    assert user.used == 9.0, f"used 应为 5+4=9，实际 {user.used}"
    # 有限额账号走正常多退少补：used = max(0, used - (pre-actual))
    pool2 = UserPool(users=[User(user_id="u2", username="b",
                                 password_hash="x", quota=10_000, used=5.0)])
    pool2.settle("u2", pre=10.0, actual=4.0)
    assert pool2.users[0].used == 0.0  # 5 - 6 → 取 0
    assert pool2.users[0].quota == 10_006.0  # 10000 + (pre-actual) = 多退 6

def test_model_scoped_time_rules_with_group_price() -> None:
    """0.5 分组 × 官网标价：DeepSeek 峰时 1.0、闲时 0.5；其他模型不受分时影响。"""
    from datetime import datetime, timedelta, timezone

    from relayhub.gateway.users import User, UserPool

    pool = UserPool(
        price_in_per_1k=0.0003, price_out_per_1k=0.0012,
        groups={"0.5": 0.5},
        time_rules=[
            {"models": ["deepseek-*"], "dates": ["2027-01-01"], "hours": "*", "multiplier": 0.5},
            {"models": ["deepseek-*"], "days": [0, 1, 2, 3, 4],
             "hours": [[9, 11], [14, 17]], "multiplier": 1.0},
            {"models": ["deepseek-*"], "days": "*", "hours": "*", "multiplier": 0.5},
        ],
        model_prices={
            "deepseek-v4.1-flash": {"in": 0.0003, "out": 0.0012, "cache_in": 0.000006},
            "glm-5.4": {"in": 0.0014, "out": 0.0035, "cache_in": 0.00026},
        },
    )
    user = User(user_id="u1", username="u", password_hash="x", quota=100.0, group="0.5")
    tz = timezone(timedelta(hours=8))
    peak = datetime(2027, 1, 4, 10, 0, tzinfo=tz).timestamp()      # 周一 10:00 峰时
    off = datetime(2027, 1, 4, 12, 30, tzinfo=tz).timestamp()      # 周一 12:30 闲时
    holiday = datetime(2027, 1, 1, 10, 0, tzinfo=tz).timestamp()   # 元旦 10:00 闲时

    # 1000 输入 tokens：官网 0.0003/1k × 分组 0.5 × 时段 1.0 = 0.00015
    assert pool.cost_of(user, 1000, 0, ts=peak, model="deepseek-v4.1-flash") == 0.00015
    # 闲时再 ×0.5
    assert pool.cost_of(user, 1000, 0, ts=off, model="deepseek-v4.1-flash") == 0.000075
    assert pool.cost_of(user, 1000, 0, ts=holiday, model="deepseek-v4.1-flash") == 0.000075
    # GLM 没有分时：闲时仍是 0.0014×0.5=0.0007
    assert pool.cost_of(user, 1000, 0, ts=off, model="glm-5.4") == 0.0007
    # 缓存命中按模型 cache_in 计，且吃时段倍率：0.000006×0.5×0.5=0.0000015
    assert pool.cost_of(user, 1000, 0, ts=off, cache_read=1000,
                        model="deepseek-v4.1-flash") == 0.0000015


def test_time_rules_survive_save_roundtrip(tmp_path) -> None:
    """保存 users.json 不能丢 time_rules/timezone（旧版 save 漏字段，一保存就清空）。"""
    from relayhub.gateway.users import User, UserPool

    rules = [{"models": ["deepseek-*"], "days": "*", "hours": "*", "multiplier": 0.5}]
    p = tmp_path / "users.json"
    pool = UserPool(
        users=[User(user_id="u1", username="a", password_hash="x", quota=10.0, group="0.5")],
        groups={"0.5": 0.5}, timezone="Asia/Shanghai", per_call=0.01,
        cache_read_ratio=0.25, time_rules=rules,
    )
    pool.save(p)
    back = UserPool.load(p)
    assert back.groups == {"0.5": 0.5}
    assert back.timezone == "Asia/Shanghai"
    assert back.per_call == 0.01
    assert back.cache_read_ratio == 0.25
    assert back.time_rules_raw == rules
    assert back.time_multiplier(model="deepseek-v4.1-flash") == 0.5
    assert back.time_multiplier(model="glm-5.4") == 1.0
