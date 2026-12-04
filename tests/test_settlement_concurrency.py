# -*- coding: utf-8 -*-
"""结算链路：预扣（pre_consume）→ 结算（settle）的并发正确性。

这条链路管的是钱：先冻结预估额度，成功按实际扣、失败全退。
单线程逻辑好看不代表并发对——两个请求同时预扣，余额可能被扣穿。

三条不变量（每条都要在并发下成立）：

1. **不超卖**：任意时刻 `quota >= 0`（不限额度账号除外，恒 -1）；
2. **不丢账**：`quota` 减少量 == 成功请求的 `actual` 之和；
3. **不撕读**：落盘后的文件与内存一致，重载不丢更新。
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from relayhub.gateway.users import UserPool, UserStore


def _pool(quota: int) -> UserPool:
    pool = UserPool()
    user = pool.register("alice", "password123")
    user.quota = quota
    return pool


def test_pre_then_settle_charges_exact_actual() -> None:
    pool = _pool(1000)
    uid = pool.users[0].user_id
    assert pool.pre_consume(uid, 200) is True
    assert pool.get(uid).quota == 800          # 先冻结
    pool.settle(uid, 200, 120)                  # 实际只花了 120
    assert pool.get(uid).quota == 880
    assert pool.get(uid).used == 120


def test_failed_request_refunds_everything() -> None:
    pool = _pool(500)
    uid = pool.users[0].user_id
    pool.pre_consume(uid, 300)
    pool.settle(uid, 300, 0)                    # 上游失败：全退
    assert pool.get(uid).quota == 500
    assert pool.get(uid).used == 0


def test_shortfall_is_charged_beyond_precharge() -> None:
    """实际超过预估时补扣——否则大 prompt 就能按小预估白嫖。"""
    pool = _pool(100)
    uid = pool.users[0].user_id
    pool.pre_consume(uid, 10)
    pool.settle(uid, 10, 60)
    assert pool.get(uid).quota == 40
    assert pool.get(uid).used == 60


def test_insufficient_quota_refuses_precharge() -> None:
    pool = _pool(50)
    uid = pool.users[0].user_id
    assert pool.pre_consume(uid, 80) is False
    assert pool.get(uid).quota == 50            # 分文未动


def test_unlimited_quota_is_never_charged() -> None:
    pool = _pool(-1)
    uid = pool.users[0].user_id
    assert pool.pre_consume(uid, 10 ** 9) is True
    pool.settle(uid, 10 ** 9, 1234)
    assert pool.get(uid).quota == -1            # 不限额度恒为 -1
    assert pool.get(uid).used == 1234


# ---------------------------------------------------------------- 并发


def test_concurrent_precharge_never_oversells(tmp_path: Path) -> None:
    """余额 1000、每次预扣 100：100 个并发里只能有 10 个成功。"""
    store = UserStore(tmp_path / "users.json")
    store.pool.register("alice", "password123")
    uid = store.pool.users[0].user_id
    store.mutate(lambda p: setattr(p.get(uid), "quota", 1000))

    results: list[bool] = []
    lock = threading.Lock()

    def hit() -> None:
        ok = store.pre_consume(uid, 100)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=hit) for _ in range(100)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    wins = sum(1 for r in results if r)
    assert wins == 10, f"应恰好 10 次成功，实际 {wins}"
    assert store.pool.get(uid).quota == 0


def test_concurrent_settle_totals_are_exact(tmp_path: Path) -> None:
    """并发 预扣→结算 之后，扣掉的总额必须等于各次 actual 之和。"""
    store = UserStore(tmp_path / "users.json")
    store.pool.register("alice", "password123")
    uid = store.pool.users[0].user_id
    store.mutate(lambda p: setattr(p.get(uid), "quota", 100000))

    actuals: list[int] = []
    lock = threading.Lock()

    def one(i: int) -> None:
        pre = 100
        actual = 40 + (i % 7) * 10
        if store.pre_consume(uid, pre):
            store.settle(uid, pre, actual)
            with lock:
                actuals.append(actual)

    threads = [threading.Thread(target=one, args=(i,)) for i in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    user = store.pool.get(uid)
    assert user.quota == 100000 - sum(actuals), "扣减总额与各次 actual 之和不一致"
    assert user.used == sum(actuals)


def test_reload_after_concurrency_keeps_accounting(tmp_path: Path) -> None:
    """落盘不丢账：重载后 quota/used 与内存一致。"""
    path = tmp_path / "users.json"
    store = UserStore(path)
    store.pool.register("alice", "password123")
    uid = store.pool.users[0].user_id
    store.mutate(lambda p: setattr(p.get(uid), "quota", 5000))

    def one() -> None:
        if store.pre_consume(uid, 50):
            store.settle(uid, 50, 30)

    threads = [threading.Thread(target=one) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    memory = store.pool.get(uid)
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    row = next(u for u in on_disk["users"] if u["user_id"] == uid)
    assert row["quota"] == memory.quota
    assert row["used"] == memory.used

    fresh = UserStore(path)
    reloaded = fresh.pool.get(uid)
    assert reloaded.quota == memory.quota
    assert reloaded.used == memory.used


def test_no_task_is_lost_under_contention(tmp_path: Path) -> None:
    """每个成功的预扣都必须能结算：成功数 == 结算次数。"""
    store = UserStore(tmp_path / "users.json")
    store.pool.register("alice", "password123")
    uid = store.pool.users[0].user_id
    store.mutate(lambda p: setattr(p.get(uid), "quota", 10 ** 6))

    succeeded: list[int] = []
    settled: list[int] = []
    lock = threading.Lock()

    def one() -> None:
        if store.pre_consume(uid, 10):
            with lock:
                succeeded.append(1)
            store.settle(uid, 10, 10)
            with lock:
                settled.append(1)

    threads = [threading.Thread(target=one) for _ in range(64)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(succeeded) == len(settled) == 64
