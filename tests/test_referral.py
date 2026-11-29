# -*- coding: utf-8 -*-
"""推荐计划：首充返利 + 人数阶梯。

规则的三条边界（都是"不做会出事"的类型）：
* 只有首充才返——注册就返会招来纯羊毛账号；
* 阶梯按**已结算人数**算——未首充的人不计入，否则刷注册就能提档；
* 不能填自己的码，也不能既被推荐又推荐别人。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from relayhub.gateway import referral


def _cfg(**kw) -> referral.ReferralConfig:
    return referral.ReferralConfig(
        enabled=True,
        tiers=[referral.Tier(1, 0.05), referral.Tier(3, 0.08), referral.Tier(10, 0.12)],
        **kw,
    )


def test_percent_picks_highest_reached_tier() -> None:
    cfg = _cfg()
    assert referral.percent_for(cfg, 0) == 0.0
    assert referral.percent_for(cfg, 1) == 0.05
    assert referral.percent_for(cfg, 3) == 0.08
    assert referral.percent_for(cfg, 99) == 0.12


def test_bind_rejects_self_and_second_bind(tmp_path: Path) -> None:
    store = referral.ReferralStore(tmp_path / "r.json")
    code_a = store.code_of("alice")
    assert store.bind(code_a, "alice") == "不能填自己的推荐码"
    assert store.bind(code_a, "bob") == ""
    assert store.bind(code_a, "bob") == "该账号已绑定推荐人"
    assert store.bind("NOPE", "carol") == "推荐码不存在"


def test_referrer_cannot_be_referred(tmp_path: Path) -> None:
    """已经推荐过别人的人，不能再被推荐——否则可以互相刷阶梯。"""
    store = referral.ReferralStore(tmp_path / "r.json")
    code_a = store.code_of("alice")
    code_b = store.code_of("bob")
    assert store.bind(code_a, "bob") == ""
    assert store.bind(code_b, "alice") == "该账号已推荐过他人，不能再被推荐"


def test_rebate_only_on_first_charge(tmp_path: Path) -> None:
    store = referral.ReferralStore(tmp_path / "r.json")
    cfg = _cfg()
    store.bind(store.code_of("alice"), "bob")
    first = store.on_first_charge(cfg, "bob", 1000)
    assert first == {"referrer": "alice", "percent": 0.05, "rebate": 50}
    # 第二次充值不返
    assert store.on_first_charge(cfg, "bob", 1000) is None


def test_tier_counts_only_settled_users(tmp_path: Path) -> None:
    store = referral.ReferralStore(tmp_path / "r.json")
    cfg = _cfg()
    code = store.code_of("alice")
    for name in ("u1", "u2", "u3"):
        store.bind(code, name)
    # 只结算两个 → 仍停在 5% 档
    store.on_first_charge(cfg, "u1", 100)
    store.on_first_charge(cfg, "u2", 100)
    assert store.stats(cfg, "alice")["percent"] == 0.05
    # 第三个结算 → 升到 8%
    third = store.on_first_charge(cfg, "u3", 1000)
    assert third is not None and third["percent"] == 0.08
    assert third["rebate"] == 80


def test_reward_cap_and_disabled(tmp_path: Path) -> None:
    store = referral.ReferralStore(tmp_path / "r.json")
    store.bind(store.code_of("alice"), "bob")
    capped = store.on_first_charge(_cfg(reward_cap=20), "bob", 10000)
    assert capped is not None and capped["rebate"] == 20

    store2 = referral.ReferralStore(tmp_path / "r2.json")
    store2.bind(store2.code_of("alice"), "bob")
    assert store2.on_first_charge(referral.ReferralConfig(enabled=False), "bob", 100) is None


def test_code_is_stable_and_config_roundtrip(tmp_path: Path) -> None:
    store = referral.ReferralStore(tmp_path / "r.json")
    code = store.code_of("alice")
    assert store.code_of("alice") == code
    assert len(code) == referral.CODE_LEN

    path = tmp_path / "referral.json"
    referral.save(path, _cfg(reward_cap=500))
    loaded = referral.load(path)
    assert loaded.enabled and loaded.reward_cap == 500
    assert [t.count for t in loaded.tiers] == [1, 3, 10]
