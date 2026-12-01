# -*- coding: utf-8 -*-
"""Passkey 的 HTTP 接口：注册 / 登录 / 列表 / 删除。

浏览器侧的 navigator.credentials 没法在测试里跑，所以这里用同一套
手工构造的认证数据打接口，验证"接口契约 + 校验链路"是通的。
"""

from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

import pytest

crypto = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from relayhub.gateway import passkey  # noqa: E402


def _cbor_head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    if length < 256:
        return bytes([(major << 5) | 24, length])
    return bytes([(major << 5) | 25]) + length.to_bytes(2, "big")


def _cbor(value) -> bytes:
    if isinstance(value, int):
        return _cbor_head(0, value) if value >= 0 else _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, dict):
        out = _cbor_head(5, len(value))
        for key, item in value.items():
            out += _cbor(key) + _cbor(item)
        return out
    raise TypeError(value)


def _cose(public) -> bytes:
    numbers = public.public_numbers()
    return _cbor({1: 2, 3: -7, -1: 1,
                  -2: numbers.x.to_bytes(32, "big"),
                  -3: numbers.y.to_bytes(32, "big")})


def _auth_data(rp_id: str, cred_id: bytes, cose: bytes, *, counter: int = 0,
               attested: bool = True) -> bytes:
    flags = 0x01 | (0x40 if attested else 0)
    data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + counter.to_bytes(4, "big")
    if attested:
        data += b"\x00" * 16 + len(cred_id).to_bytes(2, "big") + cred_id + cose
    return data


@pytest.fixture
def panel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import relayhub.paths as paths
    from relayhub.gateway.service import RelayServer, demo_router
    from relayhub.gateway.users import UserStore

    monkeypatch.setattr(paths, "passkey_path", lambda: tmp_path / "passkeys.json")
    monkeypatch.setattr(paths, "audit_path", lambda: tmp_path / "audit.jsonl")
    users = UserStore(tmp_path / "users.json")
    users.pool.allow_register = True
    users.pool.register("alice", "password123")

    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
                         users=users)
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

    call("/api/auth/login", {"username": "alice", "password": "password123"})
    try:
        yield server.base_url, call
    finally:
        server.shutdown()
        server.server_close()


def test_passkey_list_reports_availability(panel) -> None:
    _base, call = panel
    status, data = call("/api/user/passkey")
    assert status == 200 and data["available"] is True and data["credentials"] == []


def test_register_then_login_with_assertion(panel) -> None:
    base, call = panel
    rp_id = urllib.parse.urlsplit(base).hostname
    origin = base

    private = ec.generate_private_key(ec.SECP256R1())
    cose = _cose(private.public_key())
    cred_id = b"cred-http"

    status, opts = call("/api/user/passkey/options", {"kind": "register"})
    assert status == 200 and opts["challenge"]
    client = json.dumps({"type": "webauthn.create", "challenge": opts["challenge"],
                         "origin": origin}, separators=(",", ":"))
    attestation = passkey.b64url_encode(_cbor({"fmt": "none", "attStmt": {},
                                               "authData": _auth_data(rp_id, cred_id, cose)}))
    status, data = call("/api/user/passkey/verify", {
        "kind": "register", "challenge": opts["challenge"],
        "clientDataJSON": client, "attestationObject": attestation, "label": "笔记本",
    })
    assert status == 200 and data["ok"] is True

    _status, listed = call("/api/user/passkey")
    assert [c["label"] for c in listed["credentials"]] == ["笔记本"]

    # 登录：拿新挑战，签 authData + sha256(clientDataJSON)
    status, opts = call("/api/user/passkey/options", {"kind": "login"})
    auth = _auth_data(rp_id, cred_id, cose, counter=1, attested=False)
    client = json.dumps({"type": "webauthn.get", "challenge": opts["challenge"],
                         "origin": origin}, separators=(",", ":"))
    signature = private.sign(auth + hashlib.sha256(client.encode()).digest(),
                             ec.ECDSA(hashes.SHA256()))
    status, data = call("/api/user/passkey/verify", {
        "kind": "login", "challenge": opts["challenge"],
        "credentialId": passkey.b64url_encode(cred_id),
        "clientDataJSON": client,
        "authenticatorData": passkey.b64url_encode(auth),
        "signature": passkey.b64url_encode(signature),
    })
    assert status == 200 and data["ok"] is True and data["session"]


def test_challenge_is_single_use(panel) -> None:
    _base, call = panel
    _status, opts = call("/api/user/passkey/options", {"kind": "register"})
    status, data = call("/api/user/passkey/verify", {
        "kind": "register", "challenge": opts["challenge"],
        "clientDataJSON": "{}", "attestationObject": "",
    })
    assert status == 400
    # 同一挑战第二次一定失败（无论第一次因何失败，都已被消费）
    status2, _ = call("/api/user/passkey/verify", {
        "kind": "register", "challenge": opts["challenge"],
        "clientDataJSON": "{}", "attestationObject": "",
    })
    assert status2 == 400


def test_remove_unknown_credential_returns_404(panel) -> None:
    _base, call = panel
    status, data = call("/api/user/passkey/remove", {"credential_id": "nope"})
    assert status == 404 and data["ok"] is False
