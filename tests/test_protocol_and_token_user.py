"""多协议渠道 / 令牌绑定用户 / 模型自动拉取。

三件事共享一个主题：把「谁能用、走哪条线」的声明做细——
  * 渠道可声明附加协议（聚合站两种方言都收）；
  * 令牌可绑定平台用户（消费记到人头上）；
  * 模型清单可从上游拉取（只读不写，站长勾选）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from relayhub.gateway import admin as admin_module
from relayhub.gateway.pool import (
    PROTOCOL_ANTHROPIC,
    PROTOCOL_OPENAI_CHAT,
    PROTOCOL_PASSTHROUGH,
    KeyPool,
    PoolError,
    key_speaks,
)
from relayhub.gateway.router import KeyPoolRouter
from relayhub.gateway.tokens import TOKEN_PREFIX, DownstreamToken, TokenPool
from relayhub.gateway.users import UserPool
from support import FakeUpstream, make_key


# ---------------------------------------------------------------- 渠道多协议


def test_multi_protocol_roundtrip_and_dedupe(tmp_path: Path) -> None:
    key = make_key("agg", "http://127.0.0.1:9001", PROTOCOL_ANTHROPIC,
                   protocols=(PROTOCOL_OPENAI_CHAT, PROTOCOL_OPENAI_CHAT, PROTOCOL_ANTHROPIC))
    # 主协议重复声明会被归一掉
    assert key.protocols == (PROTOCOL_OPENAI_CHAT,)
    path = tmp_path / "pool.json"
    KeyPool([key]).save(path)
    loaded = KeyPool.load(path).get(key.key_id)
    assert loaded is not None
    assert loaded.protocols == (PROTOCOL_OPENAI_CHAT,)


def test_unknown_extra_protocol_rejected() -> None:
    with pytest.raises(PoolError):
        make_key("bad", "http://127.0.0.1:9001", protocols=("carrier-pigeon",))


def test_key_speaks_primary_and_extra() -> None:
    dual = make_key("dual", "http://127.0.0.1:9001", PROTOCOL_ANTHROPIC,
                    protocols=(PROTOCOL_OPENAI_CHAT,))
    single = make_key("single", "http://127.0.0.1:9002", PROTOCOL_ANTHROPIC)
    assert key_speaks(dual, PROTOCOL_ANTHROPIC)
    assert key_speaks(dual, PROTOCOL_OPENAI_CHAT)
    assert key_speaks(single, PROTOCOL_ANTHROPIC)
    assert not key_speaks(single, PROTOCOL_OPENAI_CHAT)
    # 旧数据/测试替身没有 protocols 字段时按「只说主协议」处理（对象形态）
    from types import SimpleNamespace
    legacy = SimpleNamespace(protocol=PROTOCOL_OPENAI_CHAT)
    assert key_speaks(legacy, PROTOCOL_OPENAI_CHAT)
    assert not key_speaks(legacy, PROTOCOL_ANTHROPIC)


def test_prefer_protocol_reorders_candidates_without_excluding(tmp_path: Path) -> None:
    """协议偏好：会说方言的排前面，不会的垫底但**不剔除**。"""
    with FakeUpstream(PROTOCOL_ANTHROPIC) as ant, FakeUpstream(PROTOCOL_OPENAI_CHAT) as oai:
        ant_key = make_key("ant-only", ant.base_url, PROTOCOL_ANTHROPIC)
        oai_key = make_key("oai", oai.base_url, PROTOCOL_OPENAI_CHAT)
        pool_path = tmp_path / "pool.json"
        KeyPool([ant_key, oai_key]).save(pool_path)
        router = KeyPoolRouter(KeyPool.load(pool_path), persist_path=tmp_path / "usage.json")
        payload = {"model": "glm-5.2", "max_tokens": 16,
                   "messages": [{"role": "user", "content": "ping"}]}
        # 偏好 openai：openai 渠道排前 → 第一个命中的就是它
        outcome = router.relay("glm-5.2", payload, stream=False,
                               prefer_protocol=PROTOCOL_OPENAI_CHAT)
        assert outcome.label == "oai"
        # 偏好 anthropic：anthropic 渠道排前
        outcome = router.relay("glm-5.2", payload, stream=False,
                               prefer_protocol=PROTOCOL_ANTHROPIC)
        assert outcome.label == "ant-only"
        # 无偏好：按 priority/策略原序（两渠道同优先级，保持构造顺序）
        outcome = router.relay("glm-5.2", payload, stream=False)
        assert outcome.label == "ant-only"


# ---------------------------------------------------------------- 令牌绑定用户


def _user_file(tmp_path: Path) -> Path:
    path = tmp_path / "users.json"
    pool = UserPool.load(path)
    if pool.find_by_name("alice") is None:
        pool.register("alice", "password-123")
        pool.save(path)
    return path


def test_token_stats_expose_editable_fields(tmp_path: Path) -> None:
    """面板编辑表单回填靠 stats：漏字段会让「编辑→保存」把限额悄悄清零。"""
    token = DownstreamToken(
        token_id="t1", name="app-a", token=f"{TOKEN_PREFIX}secret-t1",
        user_id="u1", quota_tokens=5000, allow_self_query=False,
        allow_passthrough=True, ip_allowlist=("10.0.0.0/8",),
    )
    stats = TokenPool([token]).stats()["tokens"][0]
    assert stats["user_id"] == "u1"
    assert stats["quota_tokens"] == 5000
    assert stats["allow_self_query"] is False
    assert stats["allow_passthrough"] is True
    assert stats["ip_allowlist"] == ["10.0.0.0/8"]


def _admin(tmp_path: Path):
    from relayhub.gateway.admin import AdminServer
    import threading
    from contextlib import contextmanager

    pool_path = tmp_path / "pool.json"
    if not pool_path.exists():
        KeyPool([]).save(pool_path)
    server = AdminServer(
        ("127.0.0.1", 0), pool_path, "adm1n",
        audit_path=tmp_path / "audit.jsonl",
        tokens_path=tmp_path / "tokens.json",
        requests_log_path=tmp_path / "requests.jsonl",
        users_path=_user_file(tmp_path),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    @contextmanager
    def ctx():
        try:
            yield server.url
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    return ctx()


def _call(base: str, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    import urllib.error
    import urllib.request
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{base}{path}", data=data, method=method)
    request.add_header("X-Admin-Token", "adm1n")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def test_admin_token_bind_user_roundtrip(tmp_path: Path) -> None:
    users = UserPool.load(_user_file(tmp_path))
    uid = users.users[0].user_id
    with _admin(tmp_path) as base:
        status, body = _call(base, "POST", "/api/tokens", {
            "name": "app-a", "user_id": uid, "quota_tokens": 100,
        })
        assert status == 200, body
        assert body["tokens"][0]["user_id"] == uid
        # 改绑/解绑
        token_id = body["tokens"][0]["token_id"]
        status, body = _call(base, "PUT", f"/api/tokens/{token_id}", {"user_id": ""})
        assert status == 200
        assert body["tokens"][0]["user_id"] == ""
        status, body = _call(base, "PUT", f"/api/tokens/{token_id}", {"user_id": uid})
        assert status == 200
        assert body["tokens"][0]["user_id"] == uid


def test_admin_token_rejects_unknown_user(tmp_path: Path) -> None:
    with _admin(tmp_path) as base:
        status, body = _call(base, "POST", "/api/tokens", {
            "name": "app-b", "user_id": "ghost-user",
        })
        assert status == 400
        assert "用户不存在" in str(body)
        # 创建时绑对、更新时写错，同样拒绝
        status, body = _call(base, "POST", "/api/tokens", {"name": "app-c"})
        token_id = body["tokens"][0]["token_id"]
        status, body = _call(base, "PUT", f"/api/tokens/{token_id}", {"user_id": "ghost"})
        assert status == 400
        assert "用户不存在" in str(body)


def test_admin_key_protocols_roundtrip(tmp_path: Path) -> None:
    with _admin(tmp_path) as base:
        status, body = _call(base, "POST", "/api/keys", {
            "label": "agg", "base_url": "http://127.0.0.1:9001",
            "protocol": PROTOCOL_ANTHROPIC,
            "protocols": [PROTOCOL_OPENAI_CHAT],
        })
        assert status == 200, body
        rec = next(k for k in body["keys"] if k["label"] == "agg")
        assert rec["protocols"] == [PROTOCOL_OPENAI_CHAT]
        key_id = rec["key_id"]
        # 未知协议 400，不静默吞
        status, body = _call(base, "PUT", f"/api/keys/{key_id}",
                             {"protocols": ["nope"]})
        assert status == 400
        # 空列表清空回单协议
        status, body = _call(base, "PUT", f"/api/keys/{key_id}", {"protocols": []})
        assert status == 200
        rec = next(k for k in body["keys"] if k["key_id"] == key_id)
        assert rec["protocols"] == []


# ---------------------------------------------------------------- 模型自动拉取


def test_fetch_models_reads_upstream_without_writing(tmp_path: Path, monkeypatch) -> None:
    key = make_key("upstream", "http://127.0.0.1:9001", PROTOCOL_OPENAI_CHAT)
    key.api_key = "sk-live"
    path = tmp_path / "pool.json"
    KeyPool([key]).save(path)

    seen: dict = {}

    def fake_get(url: str, api_key: str, auth: str, timeout: float = 15.0) -> dict:
        seen.update(url=url, api_key=api_key, auth=auth)
        return {"data": [{"id": "zeta"}, {"id": "alpha"}, {"id": "glm-5.2"}]}

    monkeypatch.setattr(admin_module.providers_module, "_get", fake_get)
    with _admin(tmp_path) as base:
        status, body = _call(base, "POST", f"/api/keys/{key.key_id}/models")
    assert status == 200, body
    # 排序回给面板勾选；**渠道 models 不被写**（只读不写是硬约束）
    assert body["models"] == ["alpha", "glm-5.2", "zeta"]
    assert body["in_use"] == ["glm-5.2"]
    stored = KeyPool.load(path).get(key.key_id)
    assert stored is not None
    assert stored.models == ("glm-5.2",)
    # openai 协议走 Bearer + /v1/models（base 没带版本段时补 /v1）
    assert seen["url"].endswith("/v1/models")
    assert seen["auth"] == "bearer"
    assert seen["api_key"] == "sk-live"


def test_fetch_models_rejects_passthrough_and_keyless(tmp_path: Path) -> None:
    pass_key = make_key("peer", "http://127.0.0.1:9001", PROTOCOL_PASSTHROUGH)
    keyless = make_key("nokey", "http://127.0.0.1:9002", PROTOCOL_OPENAI_CHAT)
    keyless.api_key = ""  # make_key 默认给了 up_key，这里模拟「自建无鉴权」渠道
    path = tmp_path / "pool.json"
    KeyPool([pass_key, keyless]).save(path)
    with _admin(tmp_path) as base:
        status, body = _call(base, "POST", f"/api/keys/{pass_key.key_id}/models")
        assert status == 400
        status, body = _call(base, "POST", f"/api/keys/{keyless.key_id}/models")
        assert status == 400
        assert "api_key" in str(body)
