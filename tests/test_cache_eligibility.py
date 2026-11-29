# -*- coding: utf-8 -*-
"""应答缓存的准入判定。

缓存一旦命中就**不上游、不计费**，所以"什么请求能缓存"是正确性问题，
不是优化问题：温度 1.2 的请求被缓存，用户要的随机内容就永远一样了。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from relayhub.gateway.service import cache_eligible


def test_only_deterministic_requests_are_cached() -> None:
    assert cache_eligible({"temperature": 0})
    assert cache_eligible({"temperature": 0.0})
    assert cache_eligible({"temperature": 0.01})


def test_sampling_requests_are_not_cached() -> None:
    # 用户要"随机内容"的典型写法
    assert not cache_eligible({"temperature": 1.2})
    assert not cache_eligible({"temperature": 0.9})
    # 缺省 temperature 由供应商决定，OpenAI 系默认 1.0 —— 同样不能缓存
    assert not cache_eligible({})


def test_tools_and_multi_candidates_skip_cache() -> None:
    # 工具调用可能有副作用：命中缓存会让用户以为执行了，实际没发出去
    assert not cache_eligible({"temperature": 0, "tools": [{"name": "pay"}]})
    assert not cache_eligible({"temperature": 0, "n": 2})
    # seed 固定时结果可复现，仍然缓存
    assert cache_eligible({"seed": 42})


def test_env_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RELAYHUB_CACHE_MODE", "off")
    assert not cache_eligible({"temperature": 0})
    monkeypatch.setenv("RELAYHUB_CACHE_MODE", "aggressive")
    assert cache_eligible({"temperature": 1.2, "tools": [{"name": "pay"}]})


# ---------------------------------------------------------------- 端到端


def _post(base: str, body: dict) -> tuple[int, dict]:
    import urllib.error
    import urllib.request

    request = urllib.request.Request(f"{base}/v1/messages",
                                     data=json.dumps(body).encode(), method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("x-api-key", "k")
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def test_temperature_zero_hits_cache_temperature_one_does_not(tmp_path: Path) -> None:
    """同一个 prompt 连发两次：温度 0 只打上游一次，温度 1 打两次。"""
    from relayhub.gateway.pool import KeyPool
    from relayhub.gateway.router import KeyPoolRouter
    from tests.support import FakeUpstream, gateway_for, make_key

    up = FakeUpstream(protocol="anthropic")
    up.__enter__()
    try:
        router = KeyPoolRouter(KeyPool([make_key("real", up.base_url)]))
        with gateway_for(router, "k") as base:
            body_zero = {"model": "glm-5.2", "max_tokens": 32, "temperature": 0,
                         "messages": [{"role": "user", "content": "写一句话"}]}
            before = len(up.server.requests)  # type: ignore[attr-defined]
            _post(base, body_zero)
            _post(base, body_zero)
            assert len(up.server.requests) - before == 1, "温度 0 的重复请求应命中缓存"  # type: ignore[attr-defined]

            body_hot = {**body_zero, "temperature": 1.0}
            before = len(up.server.requests)  # type: ignore[attr-defined]
            _post(base, body_hot)
            _post(base, body_hot)
            assert len(up.server.requests) - before == 2, "温度 1 的请求不该被缓存"  # type: ignore[attr-defined]
    finally:
        up.__exit__(None, None, None)
