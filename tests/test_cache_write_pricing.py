# -*- coding: utf-8 -*-
"""缓存写（cache_creation）计费：与读分开定价。

读的优先级链已有测试（渠道 > 站点 > 比例），这里补写的部分，
以及"不配置就完全不额外收费"这条——它最容易被顺手写成 0 价目而实际多收。
"""

from __future__ import annotations

from relayhub.gateway.users import User
from relayhub.gateway.users import UserPool as PoolAlias  # noqa: N813


def _user(quota: int = 10 ** 9) -> User:
    return User(user_id="u1", username="u1", password_hash="x", quota=quota)


def _pool(**kw):
    params = {"price_in_per_1k": 10.0, "price_out_per_1k": 0.0}
    params.update(kw)
    return PoolAlias(**params)


def test_cache_creation_unconfigured_adds_nothing() -> None:
    """没配写价时，缓存写入不额外收费（只按普通输入计价）。"""
    pool = _pool()
    assert pool.cost_of(_user(), 1000, 0) == 10
    assert pool.cost_of(_user(), 1000, 0, cache_write=1000) == 10


def test_cache_creation_site_price() -> None:
    pool = _pool(cache_write_price_per_1k=3.75)
    # 1000 输入 + 1000 写：10 + 3.75 = 13.75（小数精确计费）
    assert pool.cost_of(_user(), 1000, 0, cache_write=1000) == 13.75


def test_cache_creation_channel_price_overrides_site() -> None:
    pool = _pool(cache_write_price_per_1k=3.75)
    assert pool.cost_of(_user(), 1000, 0, cache_write=1000,
                        channel_cache_write_price=1.0) == 11


def test_read_and_write_are_independent() -> None:
    """读 0.3 / 写 3.75 同时生效：命中部分按读价，写入部分按写价。"""
    pool = _pool(cache_read_price_per_1k=0.3, cache_write_price_per_1k=3.75)
    # 2000 输入其中 1500 命中：500×10/1000 + 1500×0.3/1000 + 1000×3.75/1000
    # = 5 + 0.45 + 3.75 = 9.2（小数精确计费）
    assert pool.cost_of(_user(), 2000, 0, cache_read=1500, cache_write=1000) == 9.2
