# -*- coding: utf-8 -*-
"""v2 计费与协议（通用）：长上下文阶梯、非 token 单位价（不分时）、模型文案、
多协议原生出站、GET /api/pricing。"""

from __future__ import annotations

import re

import json
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from relayhub import paths
from relayhub.gateway import features, upstream
from relayhub.gateway.pool import (
    PROTOCOL_ANTHROPIC,
    PROTOCOL_OPENAI_CHAT,
    PoolError,
    UpstreamKey,
    key_speaks_model,
)
from relayhub.gateway.service import RelayServer, demo_router
from relayhub.gateway.tokens import TokenStore
from relayhub.gateway.upstream import outbound_protocol
from relayhub.gateway.users import User, UserPool, UserStore
from tests.support import FakeUpstream, make_key


def _user(quota: float = 100000.0) -> User:
    return User(user_id="u1", username="u1", password_hash="x", quota=quota)


def _call(base: str, path: str, body: dict | None = None, cookie: str | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        base + path, data=data, method="POST" if data is not None else "GET"
    )
    request.add_header("Content-Type", "application/json")
    if cookie:
        request.add_header("Cookie", f"rh_session={cookie}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read()), dict(response.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = raw
        return exc.code, payload, {}


# ---------------------------------------------------------------- 计费


def test_long_context_tier_reprices_whole_request() -> None:
    pool = UserPool(
        model_prices={
            "gpt-x": {
                "in": 0.008, "out": 0.04, "cache_in": 0.0004,
                "long_ctx": {"threshold": 272000, "in_mult": 2.0, "out_mult": 1.5},
            }
        },
    )
    user = _user()
    assert pool.cost_of(user, 1000, 1000, model="gpt-x") == pytest.approx(0.048)
    assert pool.cost_of(user, 272000, 0, model="gpt-x") == pytest.approx(272 * 0.008 * 2.0)
    assert pool.cost_of(user, 271999, 0, model="gpt-x") == pytest.approx(271.999 * 0.008)
    assert pool.cost_of(
        user, 272000, 1000, model="gpt-x", cache_read=272000
    ) == pytest.approx(272 * 0.0004 * 2.0 + 0.04 * 1.5)


def test_unit_priced_models_bill_by_unit_and_ignore_time_rules() -> None:
    pool = UserPool(
        model_prices={
            "ocr": {"unit": "page", "unit_price": 0.0015, "unit_tokens": 500},
            "tts": {"unit": "1k_chars", "unit_price": 0.3, "unit_tokens": 1000},
            "asr": {"unit": "hour", "unit_price": 0.78, "unit_tokens": 1800},
            "chat": {"in": 0.002, "out": 0.008},
        },
        time_rules=[
            {"models": ["chat"], "days": "*", "hours": "*", "multiplier": 2.0},
            {"models": ["ocr", "tts", "asr"], "days": "*", "hours": "*", "multiplier": 5.0},
        ],
    )
    user = _user()
    assert pool.cost_of(user, 500, 0, model="ocr") == pytest.approx(0.0015)
    assert pool.cost_of(user, 0, 0, model="ocr", units=3) == pytest.approx(0.0045)
    assert pool.cost_of(user, 1000, 0, model="tts") == pytest.approx(0.3)
    assert pool.cost_of(user, 1800, 0, model="asr") == pytest.approx(0.78)
    assert pool.cost_of(user, 1000, 1000, model="chat") == pytest.approx((0.002 + 0.008) * 2.0)


def test_per_call_only_model_charges_no_token_fee() -> None:
    pool = UserPool(model_prices={"img": {"per_call": 2.0}})
    assert pool.cost_of(_user(), 50000, 5000, model="img") == pytest.approx(2.0)


def test_unit_spec_without_tokens_is_dropped() -> None:
    cleaned = UserPool._clean_model_prices({
        "ok": {"unit": "page", "unit_price": 0.0015, "unit_tokens": 500},
        "half": {"unit": "page", "unit_price": 0.0015},
        "bad": {"unit": "NOPE", "unit_price": 1, "unit_tokens": 1},
    })
    assert cleaned == {"ok": {"unit": "page", "unit_price": 0.0015, "unit_tokens": 500.0}}


def test_model_meta_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "users.json"
    UserPool(
        model_meta={"m": {"intro": " 介绍 ", "vendor": "V", "tags": ["a", " "]}}
    ).save(path)
    back = UserPool.load(path)
    assert back.model_meta_for("m") == {"intro": "介绍", "vendor": "V", "tags": ["a"]}
    assert back.model_meta_for("missing") == {}


def test_market_exposes_intro_unit_and_long_ctx(tmp_path: Path, monkeypatch) -> None:
    users_path = tmp_path / "users.json"
    monkeypatch.setattr(paths, "users_path", lambda: users_path)
    store = UserStore(users_path)
    store.mutate(lambda p: setattr(p, "allow_register", True))
    server = RelayServer(
        ("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
        users=store, tokens=TokenStore(tmp_path / "tokens.json"),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _, _, headers = _call(
            server.base_url, "/api/auth/register",
            {"username": "v2user", "password": "password8"},
        )
        sid = headers["Set-Cookie"].split("rh_session=")[1].split(";")[0]

        def setup(pool: UserPool) -> None:
            pool.model_prices = {
                "glm-5.2": {
                    "in": 0.002, "out": 0.01, "cache_in": 0.0001,
                    "long_ctx": {"threshold": 272000, "in_mult": 2.0, "out_mult": 1.5},
                },
                "deepseek-v4-pro": {"unit": "page", "unit_price": 0.0015, "unit_tokens": 500},
            }
            pool.model_meta = {
                "glm-5.2": {"intro": "均衡模型"},
                "deepseek-v4-pro": {"intro": "按页计费"},
            }

        store.mutate(setup)
        status, body, _ = _call(server.base_url, "/api/user/models?days=7", cookie=sid)
        assert status == 200 and body["ok"]
        by = {m["model"]: m for m in body["models"]}
        glm = by["glm-5.2"]
        assert glm["intro"] == "均衡模型"
        assert glm["long_ctx"]["threshold"] == 272000
        assert glm["long_ctx"]["price_in_per_1m"] == pytest.approx(2.0 * 2.0)
        pro = by["deepseek-v4-pro"]
        assert pro["unit"] == "page"
        assert pro["unit_price"] == pytest.approx(0.0015)
        assert pro["price_in_per_1m"] == 0 and pro["per_call"] == 0
        assert pro["time_multiplier"] == 1.0
        assert pro["intro"] == "按页计费"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- 上游成本


def test_upstream_cost_per_model_long_ctx_peak_and_per_call() -> None:
    tz = ZoneInfo("Asia/Shanghai")
    monday_peak = datetime(2026, 12, 21, 10, 0, tzinfo=tz).timestamp()
    monday_noon = datetime(2026, 12, 21, 12, 30, tzinfo=tz).timestamp()
    assert datetime(2026, 12, 21, 10, 0).weekday() == 0

    key = UpstreamKey(
        key_id="multi-cost", label="k", base_url="http://up/v1", api_key="x",
        protocol=PROTOCOL_OPENAI_CHAT, cost_multiplier=0.5, peak_timezone="Asia/Shanghai",
        model_prices={
            "gpt-6.3-astra": {
                "in": 0.008, "out": 0.04, "cache_read": 0.0004, "cache_write": 0.008,
                "long_ctx": {"threshold": 272000, "in_mult": 2.0, "out_mult": 1.5},
            },
            "deepseek-flash": {
                "in": 0.001, "out": 0.004, "cache_read": 0.00002,
                "peak": {
                    "hours": [9, 10, 11, 14, 15, 16, 17],
                    "days": [1, 2, 3, 4, 5], "multiplier": 2.0,
                },
            },
            "deepseek-ocr": {"in": 0.003, "out": 0.003},
            "gpt-image-2": {"per_call": 2.0},
        },
    )
    assert float(key.upstream_cost_yuan(
        272000, 1000, ts=monday_peak, model="gpt-6.3-astra"
    )) == pytest.approx((272 * 0.008 * 2.0 + 0.04 * 1.5) * 0.5, rel=1e-6)
    assert float(key.upstream_cost_yuan(
        1000, 1000, ts=monday_peak, model="deepseek-flash"
    )) == pytest.approx((0.001 + 0.004) * 0.5 * 2.0, rel=1e-6)
    assert float(key.upstream_cost_yuan(
        1000, 1000, ts=monday_noon, model="deepseek-flash"
    )) == pytest.approx((0.001 + 0.004) * 0.5, rel=1e-6)
    assert float(key.upstream_cost_yuan(
        1000, 0, ts=monday_peak, model="deepseek-ocr"
    )) == pytest.approx(0.003 * 0.5, rel=1e-6)
    assert float(key.upstream_cost_yuan(
        0, 0, ts=monday_peak, model="gpt-image-2"
    )) == pytest.approx(1.0)
    free = UpstreamKey(
        key_id="free", label="f", base_url="http://up/v1", api_key="x",
        cost_multiplier=0.0, model_prices={"gpt-image-2": {"per_call": 2.0}},
    )
    assert free.upstream_cost(0, 0, model="gpt-image-2") == 0


# ---------------------------------------------------------------- 多协议


def test_model_protocols_roundtrip_and_speaks() -> None:
    key = UpstreamKey(
        key_id="k", label="k", base_url="http://up/v1", api_key="x",
        protocol=PROTOCOL_OPENAI_CHAT,
        protocols=("anthropic-messages", "gemini-api"),
        model_protocols={"m": ["anthropic-messages", "openai-chat"]},
    )
    assert key.model_protocols == {"m": ("anthropic-messages",)}
    assert key_speaks_model(key, "anthropic-messages", "m")
    assert not key_speaks_model(key, "gemini-api", "m")
    assert not key_speaks_model(key, "anthropic-messages", "other")
    assert outbound_protocol(key, "m", "anthropic-messages") == "anthropic-messages"
    assert outbound_protocol(key, "other", "anthropic-messages") == PROTOCOL_OPENAI_CHAT
    data = key.to_dict()
    assert data["model_protocols"] == {"m": ["anthropic-messages"]}
    assert UpstreamKey.from_dict(data).model_protocols == {"m": ("anthropic-messages",)}
    with pytest.raises(PoolError):
        UpstreamKey(
            key_id="bad", label="b", base_url="http://up/v1", api_key="x",
            protocol=PROTOCOL_OPENAI_CHAT, model_protocols={"m": ["nope"]},
        )


def test_multi_protocol_channel_uses_native_anthropic_outbound() -> None:
    key = make_key(
        "multi", "http://127.0.0.1:9", protocol=PROTOCOL_OPENAI_CHAT,
        protocols=("anthropic-messages",),
        model_protocols={"glm-5.2": ("anthropic-messages",)},
    )
    payload = {
        "model": "glm-5.2", "max_tokens": 32,
        "messages": [{"role": "user", "content": "ping"}],
    }
    with FakeUpstream(protocol=PROTOCOL_ANTHROPIC) as up:
        key.base_url = up.base_url
        reply = upstream.call_once(key, payload, wanted_protocol="anthropic-messages")
        assert reply.tokens_in == 7 and reply.tokens_out == 5
        assert up.requests[-1]["path"].endswith("/messages")
        headers = up.requests[-1]["headers"]
        assert headers.get("x-api-key") == "up_key"
        assert "anthropic-version" in headers
        events = list(upstream.stream_events(
            key, payload, wanted_protocol="anthropic-messages"
        ))
        assert events
        assert up.requests[-1]["path"].endswith("/messages")

    with FakeUpstream(protocol=PROTOCOL_OPENAI_CHAT) as up2:
        key.base_url = up2.base_url
        upstream.call_once(
            key, {**payload, "model": "ocr-model"}, wanted_protocol="anthropic-messages"
        )
        assert up2.requests[-1]["path"].endswith("/chat/completions")


# ---------------------------------------------------------------- GET /api/pricing


def test_pricing_endpoint_switch_and_newapi_shape(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("RELAYHUB_HOME", str(tmp_path))
    users_path = paths.users_path()
    pool = UserPool(
        allow_register=True,
        groups={"default": 1.0},
        model_prices={
            "glm-5.2": {
                "in": 0.002, "out": 0.01, "cache_in": 0.0001,
                "long_ctx": {"threshold": 272000, "in_mult": 2.0, "out_mult": 1.5},
            },
            "ocr-model": {"unit": "page", "unit_price": 0.0015, "unit_tokens": 500},
            "gpt-image-2": {"per_call": 2.0},
        },
        model_meta={"glm-5.2": {"intro": "均衡模型"}, "ocr-model": {"intro": "按页计费"}},
    )
    pool.save(users_path)
    server = RelayServer(
        ("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
        users=UserStore(users_path), tokens=TokenStore(tmp_path / "tokens.json"),
        request_log=tmp_path / "requests.jsonl",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        assert _call(base, "/api/pricing")[0] == 404
        assert features.pricing_enabled(paths.features_path()) is False
        features.save(paths.features_path(), {"pricing_enabled": True})
        status, body, _ = _call(base, "/api/pricing")
        assert status == 200, body
        assert body["success"] is True
        assert body["group_ratio"] == {"default": 1.0}
        assert body["usable_group"] == {"default": "default"}
        assert set(body["model_order"]) == {"glm-5.2", "ocr-model", "gpt-image-2"}
        assert "openai" in body["supported_endpoint"]
        assert isinstance(body["vendors"], list) and body["vendors"]
        by = {row["model_name"]: row for row in body["data"]}

        glm = by["glm-5.2"]
        assert glm["quota_type"] == 0
        assert glm["model_ratio"] == pytest.approx(0.002 * 1000 / 2)
        assert glm["completion_ratio"] == pytest.approx(0.01 / 0.002)
        assert glm["enable_groups"] == ["default"]
        assert glm["description"] == "均衡模型"
        assert glm["long_context"] == {
            "threshold": 272000, "input_multiplier": 2.0, "output_multiplier": 1.5,
        }
        assert glm["group_prices"]["default"]["input_per_1m"] == pytest.approx(2.0)
        assert glm["group_prices"]["default"]["long_context"]["input_per_1m"] == pytest.approx(4.0)

        unit_row = by["ocr-model"]
        assert unit_row["unit"] == "page"
        assert unit_row["unit_price"] == pytest.approx(0.0015)
        assert unit_row["group_prices"]["default"]["unit_price"] == pytest.approx(0.0015)
        assert unit_row["description"] == "按页计费"

        image = by["gpt-image-2"]
        assert image["quota_type"] == 1 and image["model_price"] == pytest.approx(2.0)

        dumped = json.dumps(body, ensure_ascii=False).lower()
        for word in ("upstream", "base_url", "api_key", "\"cost"):
            assert word not in dumped
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- Claude Code 中继


def test_ensure_claude_code_body_fills_fingerprint() -> None:
    from relayhub.gateway.upstream import ensure_claude_code_body

    body = ensure_claude_code_body({"model": "claude-opus-5-5", "messages": []})
    assert body["system"][0]["text"].startswith("You are Claude Code")
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert re.match(
        r"^user_[0-9a-f]{16,}_account_[0-9a-f-]{8,}_session_[0-9a-f-]{8,}$",
        body["metadata"]["user_id"],
    )
    good_uid = ("user_" + "a" * 64 + "_account_11111111-2222-3333-4444-555555555555"
                "_session_66666666-7777-8888-9999-aaaaaaaaaaaa")
    body2 = ensure_claude_code_body({
        "system": [{"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."}],
        "metadata": {"user_id": good_uid},
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert len(body2["system"]) == 1
    assert body2["metadata"]["user_id"] == good_uid
    body3 = ensure_claude_code_body({"system": "extra rules", "messages": []})
    assert len(body3["system"]) == 2 and body3["system"][1]["text"] == "extra rules"
    body4 = ensure_claude_code_body({"model": "x", "temperature": 0.5, "messages": [{"role": "user", "content": "hi"}]})
    assert body4["temperature"] == 0.5 and body4["model"] == "x"


def test_user_pool_client_policies_roundtrip(tmp_path) -> None:
    from relayhub.gateway.users import UserPool

    pool = UserPool(client_policies={"vip": "claude-code", "bad": "nope"})
    assert pool.client_policies == {"vip": "claude-code"}
    assert pool.client_policy_for("vip") == "claude-code"
    assert pool.client_policy_for("default") == ""
    path = tmp_path / "users.json"
    pool.save(path)
    loaded = UserPool.load(path)
    assert loaded.client_policies == {"vip": "claude-code"}


def test_claude_code_group_gate_and_outbound_relay(tmp_path) -> None:
    """仅限 Claude Code 的分组：普通客户端 403；Claude Code 请求 200 且出站补齐指纹。"""
    import threading
    import urllib.error
    import urllib.request

    from relayhub.gateway import reqlog as _reqlog
    from relayhub.gateway.pool import KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter
    from relayhub.gateway.service import RelayServer
    from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
    from relayhub.gateway.users import User, UserPool, UserStore, hash_password
    from support import FakeUpstream

    with FakeUpstream(protocol="anthropic-messages") as up:
        key = UpstreamKey(
            key_id="claude-1", label="claude", base_url=up.base_url,
            api_key="up_key", protocol="anthropic-messages",
            models=("claude-opus-5-5",), model_windows={"claude-opus-5-5": 1000000},
            group="vip", claude_code_relay=True, cost_multiplier=1.2,
            model_prices={"claude-opus-5-5": {"in": 0.004, "out": 0.02, "cache_read": 0.0002}},
            extra_headers={
                "User-Agent": "claude-cli/2.1.0 (external, cli)",
                "x-app": "cli",
                "anthropic-beta": "claude-code-20250219,oauth-2025-04-20",
            },
        )
        router = KeyPoolRouter(KeyPool([key]))
        users_path = tmp_path / "users.json"
        UserPool(
            [User(user_id="u1", username="claudeuser", password_hash=hash_password("password8"), quota=100.0, group="vip")],
            groups={"vip": 2.0},
            model_prices={"claude-opus-5-5": {"in": 0.004, "out": 0.02, "cache_in": 0.0002}},
            client_policies={"vip": "claude-code"},
        ).save(users_path)
        tokens_path = tmp_path / "tokens.json"
        TokenPool([DownstreamToken(
            token_id="tid-c1", name="ck", token="rh_claude", user_id="u1",
            channel_group="vip",
        )]).save(tokens_path)
        log_path = tmp_path / "requests.jsonl"
        server = RelayServer(
            ("127.0.0.1", 0), router, api_key=None, event_delay=0.0,
            users=UserStore(users_path), tokens=TokenStore(tokens_path),
            request_log=log_path,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post(headers: dict, body: dict) -> tuple[int, dict]:
                req = urllib.request.Request(
                    f"{server.base_url}/v1/messages",
                    data=json.dumps(body).encode(), method="POST",
                )
                req.add_header("Content-Type", "application/json")
                req.add_header("x-api-key", "rh_claude")
                for k, v in headers.items():
                    req.add_header(k, v)
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        return resp.status, json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode())

            body = {"model": "claude-opus-5-5", "max_tokens": 8,
                    "messages": [{"role": "user", "content": "hi"}]}
            status, payload = post({"User-Agent": "python-urllib/3.11"}, body)
            assert status == 403, payload
            assert "Claude Code" in json.dumps(payload, ensure_ascii=False)
            assert len(up.requests) == 0

            cc_headers = {
                "User-Agent": "claude-cli/2.1.0 (external, cli)",
                "x-app": "cli",
                "anthropic-beta": "claude-code-20250219,oauth-2025-04-20",
            }
            status, payload = post(cc_headers, body)
            assert status == 200, payload
            assert len(up.requests) == 1
            seen = up.requests[0]
            assert seen["path"].endswith("/messages")
            assert seen["headers"]["user-agent"].startswith("claude-cli/")
            assert seen["headers"]["x-app"] == "cli"
            assert "claude-code-20250219" in seen["headers"]["anthropic-beta"]
            sent = seen["body"]
            assert sent["system"][0]["text"].startswith("You are Claude Code")
            assert re.match(
                r"^user_[0-9a-f]{16,}_account_[0-9a-f-]{8,}_session_[0-9a-f-]{8,}$",
                sent["metadata"]["user_id"],
            )
            stored = UserPool.load(users_path)
            spent = 100.0 - stored.get("u1").quota
            assert spent == pytest.approx((7 * 0.004 + 5 * 0.02) / 1000 * 2.0, rel=1e-3)
            lines = _reqlog.tail(log_path, limit=10)
            assert lines and lines[-1]["ok"] is True
            assert float(lines[-1]["upstream_cost_yuan_str"]) == pytest.approx(
                (7 * 0.004 + 5 * 0.02) / 1000 * 1.2, rel=1e-3
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def test_images_generations_endpoint_relays_and_bills_per_call(tmp_path) -> None:
    """/v1/images/generations：转发上游 Images API、按次计费，非图像模型 404。"""
    import threading
    import urllib.error
    import urllib.request

    from relayhub.gateway import reqlog as _reqlog
    from relayhub.gateway.pool import KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter
    from relayhub.gateway.service import RelayServer
    from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
    from relayhub.gateway.users import User, UserPool, UserStore, hash_password
    from support import FakeUpstream

    with FakeUpstream(protocol="openai-chat") as up:
        key = UpstreamKey(
            key_id="img-1", label="img", base_url=up.base_url, api_key="up_key",
            protocol="openai-chat", models=("gpt-image-2",), group="p",
            model_protocols={"gpt-image-2": ("openai-images",)},
            cost_multiplier=0.01,
            model_prices={"gpt-image-2": {"per_call": 2.0}},
        )
        router = KeyPoolRouter(KeyPool([key]))
        users_path = tmp_path / "users.json"
        UserPool(
            [User(user_id="u1", username="imguser", password_hash=hash_password("password8"), quota=10.0)],
            groups={"p": 0.3},
            model_prices={"gpt-image-2": {"per_call": 2.0}},
        ).save(users_path)
        tokens_path = tmp_path / "tokens.json"
        TokenPool([DownstreamToken(token_id="tid-i1", name="ik", token="rh_img", user_id="u1", channel_group="p")]).save(tokens_path)
        log_path = tmp_path / "requests.jsonl"
        server = RelayServer(
            ("127.0.0.1", 0), router, api_key=None, event_delay=0.0,
            users=UserStore(users_path), tokens=TokenStore(tokens_path),
            request_log=log_path,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post(model: str) -> tuple[int, dict]:
                req = urllib.request.Request(
                    f"{server.base_url}/v1/images/generations",
                    data=json.dumps({"model": model, "prompt": "a red dot", "size": "1024x1024"}).encode(),
                    method="POST",
                )
                req.add_header("Content-Type", "application/json")
                req.add_header("x-api-key", "rh_img")
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        return resp.status, json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode())

            status, payload = post("gpt-image-2")
            assert status == 200, payload
            assert payload["data"][0]["b64_json"]
            assert len(up.requests) == 1
            seen = up.requests[0]
            assert seen["path"].endswith("/images/generations")
            assert seen["headers"]["authorization"] == "Bearer up_key"
            assert seen["body"]["model"] == "gpt-image-2"
            # 按次 2 元 × 用户分组倍率 0.3（vip? 这里用 group p 但 OSS multiplier_for 看 user.group）
            stored = UserPool.load(users_path)
            spent = 10.0 - stored.get("u1").quota
            assert spent == pytest.approx(2.0)
            lines = _reqlog.tail(log_path, limit=10)
            assert lines[-1]["ok"] is True and lines[-1]["dialect"] == "openai"
            assert float(lines[-1]["upstream_cost_yuan_str"]) == pytest.approx(0.02)
            up_before = len(up.requests)
            status, payload = post("glm-5.3")
            assert status == 404 and "图像" in json.dumps(payload, ensure_ascii=False)
            assert len(up.requests) == up_before
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
