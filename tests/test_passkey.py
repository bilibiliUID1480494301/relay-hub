# -*- coding: utf-8 -*-
"""Passkey（WebAuthn）验签核心。

没有浏览器可用，所以这里**手工构造**认证数据与签名，直接打验证层：
CBOR 解 COSE 公钥、RP ID 哈希、挑战校验、签名校验、计数器回退。

真机（Touch ID / Windows Hello）的行为差异只能在浏览器里验，这里守不住。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

crypto = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from relayhub.gateway import passkey  # noqa: E402

RP_ID = "hub.example.com"
ORIGIN = "https://hub.example.com"


def _cbor_head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    if length < 256:
        return bytes([(major << 5) | 24, length])
    return bytes([(major << 5) | 25]) + length.to_bytes(2, "big")


def _cbor(value) -> bytes:
    """只够编码 COSE 映射的极简 CBOR。"""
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


def _cose_key(public) -> bytes:
    numbers = public.public_numbers()
    return _cbor({1: 2, 3: -7, -1: 1,
                  -2: numbers.x.to_bytes(32, "big"),
                  -3: numbers.y.to_bytes(32, "big")})


def _auth_data(credential_id: bytes, cose: bytes, *, counter: int = 0,
               flags: int = passkey.FLAG_UP | passkey.FLAG_AT) -> bytes:
    rp_hash = hashlib.sha256(RP_ID.encode()).digest()
    data = rp_hash + bytes([flags]) + counter.to_bytes(4, "big")
    if flags & passkey.FLAG_AT:
        data += b"\x00" * 16                      # aaguid
        data += len(credential_id).to_bytes(2, "big") + credential_id
        data += cose
    return data


def _client_data(kind: str, challenge: str, origin: str = ORIGIN) -> str:
    return json.dumps({"type": kind, "challenge": challenge, "origin": origin},
                      separators=(",", ":"))


def _attestation(auth: bytes) -> str:
    return passkey.b64url_encode(_cbor({"fmt": "none", "attStmt": {}, "authData": auth}))


def test_register_and_assert_roundtrip(tmp_path: Path) -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    cose = _cose_key(private.public_key())
    cred_id = b"credential-1"
    challenge = passkey.b64url_encode(b"challenge-bytes")

    credential = passkey.verify_registration(
        client_data_json=_client_data("webauthn.create", challenge),
        attestation_object=_attestation(_auth_data(cred_id, cose)),
        challenge=challenge, origin=ORIGIN, rp_id=RP_ID,
    )
    assert credential.credential_id == passkey.b64url_encode(cred_id)

    # 登录：authData 不带 AT，签名覆盖 authData + sha256(clientDataJSON)
    auth = _auth_data(cred_id, cose, counter=5, flags=passkey.FLAG_UP)
    client = _client_data("webauthn.get", challenge)
    signed = auth + hashlib.sha256(client.encode()).digest()
    signature = private.sign(signed, ec.ECDSA(hashes.SHA256()))

    counter = passkey.verify_assertion(
        credential=credential, client_data_json=client,
        authenticator_data=passkey.b64url_encode(auth),
        signature=passkey.b64url_encode(signature),
        challenge=challenge, origin=ORIGIN, rp_id=RP_ID,
    )
    assert counter == 5


def test_challenge_mismatch_is_rejected() -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(passkey.PasskeyError, match="挑战"):
        passkey.verify_registration(
            client_data_json=_client_data("webauthn.create", "other"),
            attestation_object=_attestation(_auth_data(b"c", _cose_key(private.public_key()))),
            challenge="expected", origin=ORIGIN, rp_id=RP_ID,
        )


def test_origin_mismatch_is_rejected() -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    challenge = passkey.b64url_encode(b"x")
    with pytest.raises(passkey.PasskeyError, match="来源站点"):
        passkey.verify_registration(
            client_data_json=_client_data("webauthn.create", challenge,
                                          origin="https://evil.example"),
            attestation_object=_attestation(_auth_data(b"c", _cose_key(private.public_key()))),
            challenge=challenge, origin=ORIGIN, rp_id=RP_ID,
        )


def test_wrong_rp_id_is_rejected() -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    challenge = passkey.b64url_encode(b"x")
    with pytest.raises(passkey.PasskeyError, match="RP ID"):
        passkey.verify_registration(
            client_data_json=_client_data("webauthn.create", challenge),
            attestation_object=_attestation(_auth_data(b"c", _cose_key(private.public_key()))),
            challenge=challenge, origin=ORIGIN, rp_id="other.example",
        )


def test_signature_tampering_is_rejected() -> None:
    private = ec.generate_private_key(ec.SECP256R1())
    cose = _cose_key(private.public_key())
    credential = passkey.Credential(credential_id=passkey.b64url_encode(b"c"),
                                    public_key=passkey.b64url_encode(cose))
    challenge = passkey.b64url_encode(b"x")
    auth = _auth_data(b"c", cose, counter=3, flags=passkey.FLAG_UP)
    client = _client_data("webauthn.get", challenge)
    signed = auth + hashlib.sha256(client.encode()).digest()
    signature = private.sign(signed, ec.ECDSA(hashes.SHA256()))

    tampered = bytearray(signature)
    tampered[-1] ^= 0xFF
    with pytest.raises(passkey.PasskeyError, match="签名"):
        passkey.verify_assertion(
            credential=credential, client_data_json=client,
            authenticator_data=passkey.b64url_encode(auth),
            signature=passkey.b64url_encode(bytes(tampered)),
            challenge=challenge, origin=ORIGIN, rp_id=RP_ID,
        )


def test_counter_regression_is_rejected() -> None:
    """计数器倒退 = 凭证可能被复制，宁可拒绝登录。"""
    private = ec.generate_private_key(ec.SECP256R1())
    cose = _cose_key(private.public_key())
    credential = passkey.Credential(credential_id=passkey.b64url_encode(b"c"),
                                    public_key=passkey.b64url_encode(cose),
                                    sign_count=10)
    challenge = passkey.b64url_encode(b"x")
    auth = _auth_data(b"c", cose, counter=9, flags=passkey.FLAG_UP)
    client = _client_data("webauthn.get", challenge)
    signature = private.sign(auth + hashlib.sha256(client.encode()).digest(),
                             ec.ECDSA(hashes.SHA256()))
    with pytest.raises(passkey.PasskeyError, match="计数器"):
        passkey.verify_assertion(
            credential=credential, client_data_json=client,
            authenticator_data=passkey.b64url_encode(auth),
            signature=passkey.b64url_encode(signature),
            challenge=challenge, origin=ORIGIN, rp_id=RP_ID,
        )


def test_store_roundtrip(tmp_path: Path) -> None:
    store = passkey.PasskeyStore(tmp_path / "passkeys.json")
    store.add("u1", passkey.Credential(credential_id="c1", public_key="pk", label="笔记本"))
    assert store.list_for("u1")[0].label == "笔记本"
    found = store.find("c1")
    assert found is not None and found[0] == "u1"
    store.touch("c1", 7)
    assert store.list_for("u1")[0].sign_count == 7
    assert store.remove("u1", "c1") is True
    assert store.list_for("u1") == []
