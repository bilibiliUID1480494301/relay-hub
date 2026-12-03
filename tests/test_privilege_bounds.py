# -*- coding: utf-8 -*-
"""复测缺陷回归：普通用户不能自授无限额度；写盘文件权限收紧。

两条都不是"功能缺失"，而是**权限上界缺失**：
* 令牌额度只有下界 → 用户把闸门抬到 1e12，绕过站点配额；
* os.replace 沿用临时文件权限 → users.json（口令哈希）比 tokens.json 更宽。
"""

from __future__ import annotations

import json
import os
import stat
import threading
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

import pytest


@pytest.fixture
def panel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import relayhub.paths as paths
    from relayhub.gateway.service import RelayServer, demo_router
    from relayhub.gateway.tokens import TokenStore
    from relayhub.gateway.users import UserStore

    monkeypatch.setattr(paths, "audit_path", lambda: tmp_path / "audit.jsonl")
    users = UserStore(tmp_path / "users.json")
    users.pool.allow_register = True
    users.pool.register("qa_alice", "password123")
    # 账户额度 1000，非不限量
    users.mutate(lambda pool: setattr(pool.get(pool.users[0].user_id), "quota", 1000))

    tokens = TokenStore(tmp_path / "tokens.json")
    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
                         users=users, tokens=tokens)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def call(path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(server.base_url + path, data=data,
                                         method="POST" if data else "GET")
        request.add_header("Content-Type", "application/json")
        try:
            with opener.open(request, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or "{}")

    call("/api/auth/login", {"username": "qa_alice", "password": "password123"})
    try:
        yield call, tmp_path, tokens
    finally:
        server.shutdown()
        server.server_close()


def test_token_quota_is_clamped_to_account(panel) -> None:
    call, _tmp, _tokens = panel
    status, data = call("/api/user/tokens", {"name": "selfgrant-1",
                                             "quota_tokens": 999999999999})
    assert status == 200 and data["ok"] is True
    created = [t for t in data["tokens"] if t["name"] == "selfgrant-1"][0]
    assert created["quota_tokens"] == 1000, "令牌额度不能超过账户额度"


def test_token_days_are_clamped(panel) -> None:
    call, _tmp, _tokens = panel
    status, data = call("/api/user/tokens", {"name": "long", "days": 36500})
    assert status == 200
    created = [t for t in data["tokens"] if t["name"] == "long"][0]
    # 3650 天 ≈ 10 年，而不是请求的 36500 天（100 年）
    import time as _time

    days = (created["expires_at"] - _time.time()) / 86400
    assert 3600 < days <= 3660, f"有效期应被收紧到 10 年内，实际 {days:.0f} 天"


def test_token_update_cannot_raise_ceiling(panel) -> None:
    call, _tmp, _tokens = panel
    _status, data = call("/api/user/tokens", {"name": "k1", "quota_tokens": 100})
    token_id = [t for t in data["tokens"] if t["name"] == "k1"][0]["token_id"]
    status, data = call("/api/user/tokens/update",
                        {"token_id": token_id, "quota_tokens": 10 ** 15})
    assert status == 200
    updated = [t for t in data["tokens"] if t["token_id"] == token_id][0]
    assert updated["quota_tokens"] == 1000, "改令牌不能成为抬升闸门的后门"


@pytest.mark.skipif(os.name != "posix", reason="Windows 的 chmod 不映射到实际 ACL")
def test_users_json_is_private(tmp_path: Path) -> None:
    from relayhub.gateway.atomicio import write_json_atomic

    target = tmp_path / "users.json"
    write_json_atomic(target, {"users": [{"username": "a", "password_hash": "x"}]})
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600, f"users.json 权限应为 600，实际 {oct(mode)}"
