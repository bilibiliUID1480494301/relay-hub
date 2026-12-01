"""Passkey（WebAuthn）核心：解析与验签。

只做**验证**，不做渲染：浏览器侧 `navigator.credentials` 由前端调用，
这里负责「这段数据是不是真的、是不是这次挑战」。

依赖：`cryptography`（可选）。没装时 `available()` 为 False，
调用方应当把 Passkey 入口显示为不可用，而不是抛异常——登录入口不能因为
一个可选功能而整体不可用。

三条安全约束（写死，不做开关）：

1. **挑战一次性**：用过即删，且 5 分钟过期；
2. **来源与 RP ID 必校验**：`origin` 与 `rpId` 都要与站点一致，否则任何站点
   都能拿你的凭证来做断言；
3. **计数器只进不退**：`sign_count` 变小视为克隆凭证，直接拒绝。
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .atomicio import write_json_atomic

try:  # 可选依赖
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    _HAS_CRYPTO = True
except Exception:  # noqa: BLE001
    _HAS_CRYPTO = False

CHALLENGE_TTL = 300.0
FLAG_UP = 0x01      # user present
FLAG_AT = 0x40      # attested credential data included


def available() -> bool:
    return _HAS_CRYPTO


class PasskeyError(RuntimeError):
    """验证失败。消息面向用户，不含内部细节。"""


# ---------------------------------------------------------------- CBOR


def _cbor_read(data: bytes, offset: int = 0) -> tuple[Any, int]:
    """极简 CBOR 解码：只覆盖 COSE 公钥需要的类型。

    不引第三方库的理由：WebAuthn 里只需要解开一个 77 字节的 EC2 公钥映射，
    为此引一个完整 CBOR 依赖不值得。
    """
    if offset >= len(data):
        raise PasskeyError("COSE 数据不完整")
    head = data[offset]
    major, info = head >> 5, head & 0x1F
    offset += 1

    def read_len(value: int) -> int:
        nonlocal offset
        if value < 24:
            return value
        size = {24: 1, 25: 2, 26: 4, 27: 8}.get(value)
        if size is None:
            raise PasskeyError(f"不支持的 CBOR 长度标记 {value}")
        chunk = data[offset:offset + size]
        if len(chunk) < size:
            raise PasskeyError("COSE 数据不完整")
        offset += size
        return int.from_bytes(chunk, "big")

    if major == 0:
        return read_len(info), offset
    if major == 1:
        return -1 - read_len(info), offset
    if major == 2:      # bytes
        length = read_len(info)
        chunk = data[offset:offset + length]
        offset += length
        return chunk, offset
    if major == 3:      # text
        length = read_len(info)
        chunk = data[offset:offset + length]
        offset += length
        return chunk.decode("utf-8", "replace"), offset
    if major == 5:      # map
        result: dict[Any, Any] = {}
        for _ in range(read_len(info)):
            key, offset = _cbor_read(data, offset)
            value, offset = _cbor_read(data, offset)
            result[key] = value
        return result, offset
    raise PasskeyError(f"不支持的 CBOR 类型 {major}")


def parse_cose_key(raw: bytes) -> Any:
    """COSE EC2 → cryptography 公钥。只接受 ES256 / P-256。"""
    if not _HAS_CRYPTO:
        raise PasskeyError("服务端未安装 cryptography，无法校验 Passkey")
    cose, _ = _cbor_read(raw)
    if not isinstance(cose, dict):
        raise PasskeyError("公钥格式不对")
    if cose.get(1) != 2 or cose.get(-1) != 1:
        raise PasskeyError("仅支持 ES256（P-256）凭证")
    x, y = cose.get(-2), cose.get(-3)
    if not isinstance(x, bytes) or not isinstance(y, bytes):
        raise PasskeyError("公钥坐标缺失")
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    ).public_key()
    return public


# ---------------------------------------------------------------- 数据解析


@dataclass
class AuthData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential_id: bytes = b""
    cose_key: bytes = b""
    raw: bytes = b""


def parse_auth_data(raw: bytes) -> AuthData:
    if len(raw) < 37:
        raise PasskeyError("认证数据过短")
    rp_hash = raw[0:32]
    flags = raw[32]
    counter = int.from_bytes(raw[33:37], "big")
    data = AuthData(rp_id_hash=rp_hash, flags=flags, sign_count=counter, raw=raw)
    if flags & FLAG_AT:
        if len(raw) < 55:
            raise PasskeyError("缺少凭证数据")
        cred_len = int.from_bytes(raw[53:55], "big")
        start = 55
        data.credential_id = raw[start:start + cred_len]
        rest = raw[start + cred_len:]
        if not rest:
            raise PasskeyError("缺少公钥")
        # 公钥是 CBOR 映射：解一处即可知道它占了几个字节
        _, consumed = _cbor_read(rest)
        data.cose_key = rest[:consumed]
    return data


def _b64url_decode(value: str) -> bytes:
    text = str(value or "").strip()
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + padding)
    except Exception as exc:  # noqa: BLE001
        raise PasskeyError("base64url 解码失败") from exc


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _check_client_data(client_data_json: str, *, expected_type: str,
                       challenge: str, origin: str) -> None:
    try:
        payload = json.loads(client_data_json)
    except ValueError as exc:
        raise PasskeyError("clientDataJSON 不是合法 JSON") from exc
    if payload.get("type") != expected_type:
        raise PasskeyError(f"操作类型不匹配（期望 {expected_type}）")
    if not secrets.compare_digest(str(payload.get("challenge") or ""), challenge):
        raise PasskeyError("挑战不匹配或已过期")
    if origin and str(payload.get("origin") or "").rstrip("/") != origin.rstrip("/"):
        raise PasskeyError("来源站点不匹配")


# ---------------------------------------------------------------- 存储


@dataclass
class Credential:
    credential_id: str
    public_key: str          # COSE 的 base64url
    sign_count: int = 0
    label: str = ""
    created_at: float = 0.0
    last_used: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"credential_id": self.credential_id, "public_key": self.public_key,
                "sign_count": self.sign_count, "label": self.label,
                "created_at": self.created_at, "last_used": self.last_used}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Credential":
        return cls(credential_id=str(raw.get("credential_id") or ""),
                   public_key=str(raw.get("public_key") or ""),
                   sign_count=int(raw.get("sign_count") or 0),
                   label=str(raw.get("label") or ""),
                   created_at=float(raw.get("created_at") or 0.0),
                   last_used=float(raw.get("last_used") or 0.0))


@dataclass
class PasskeyStore:
    path: Path
    _lock: Any = field(default_factory=lambda: __import__("threading").Lock(), repr=False)

    def _read(self) -> dict[str, list[Credential]]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        out: dict[str, list[Credential]] = {}
        for user_id, items in (raw.get("users") or {}).items():
            out[str(user_id)] = [Credential.from_dict(i) for i in items if isinstance(i, dict)]
        return out

    def _write(self, data: dict[str, list[Credential]]) -> None:
        write_json_atomic(self.path, {
            "users": {uid: [c.to_dict() for c in items] for uid, items in data.items()}
        })

    def list_for(self, user_id: str) -> list[Credential]:
        with self._lock:
            return list(self._read().get(user_id, []))

    def add(self, user_id: str, credential: Credential) -> None:
        with self._lock:
            data = self._read()
            data.setdefault(user_id, []).append(credential)
            self._write(data)

    def find(self, credential_id: str) -> tuple[str, Credential] | None:
        with self._lock:
            for user_id, items in self._read().items():
                for item in items:
                    if item.credential_id == credential_id:
                        return user_id, item
            return None

    def touch(self, credential_id: str, sign_count: int) -> None:
        with self._lock:
            data = self._read()
            for items in data.values():
                for item in items:
                    if item.credential_id == credential_id:
                        item.sign_count = sign_count
                        item.last_used = time.time()
                        self._write(data)
                        return

    def remove(self, user_id: str, credential_id: str) -> bool:
        with self._lock:
            data = self._read()
            items = data.get(user_id) or []
            kept = [c for c in items if c.credential_id != credential_id]
            if len(kept) == len(items):
                return False
            data[user_id] = kept
            self._write(data)
            return True


# ---------------------------------------------------------------- 流程


def verify_registration(*, client_data_json: str, attestation_object: str,
                        challenge: str, origin: str, rp_id: str) -> Credential:
    """校验注册：返回可入库的凭证（公钥已转成 COSE 原文）。"""
    _check_client_data(client_data_json, expected_type="webauthn.create",
                       challenge=challenge, origin=origin)
    att = _b64url_decode(attestation_object)
    # attestationObject = CBOR{authData, fmt, attStmt}，只需要 authData
    outer, _ = _cbor_read(att)
    if not isinstance(outer, dict) or "authData" not in outer:
        raise PasskeyError("attestationObject 结构不对")
    auth = parse_auth_data(outer["authData"])
    if hashlib.sha256(rp_id.encode("utf-8")).digest() != auth.rp_id_hash:
        raise PasskeyError("RP ID 不匹配")
    if not auth.flags & FLAG_UP:
        raise PasskeyError("用户未完成验证")
    if not auth.credential_id or not auth.cose_key:
        raise PasskeyError("缺少凭证公钥")
    parse_cose_key(auth.cose_key)     # 只验证能被解析
    return Credential(credential_id=b64url_encode(auth.credential_id),
                      public_key=b64url_encode(auth.cose_key),
                      sign_count=auth.sign_count, created_at=time.time())


def verify_assertion(*, credential: Credential, client_data_json: str,
                     authenticator_data: str, signature: str,
                     challenge: str, origin: str, rp_id: str) -> int:
    """校验登录断言，返回新的 sign_count。"""
    _check_client_data(client_data_json, expected_type="webauthn.get",
                       challenge=challenge, origin=origin)
    auth_raw = _b64url_decode(authenticator_data)
    auth = parse_auth_data(auth_raw)
    if hashlib.sha256(rp_id.encode("utf-8")).digest() != auth.rp_id_hash:
        raise PasskeyError("RP ID 不匹配")
    if not auth.flags & FLAG_UP:
        raise PasskeyError("用户未完成验证")
    if credential.sign_count and auth.sign_count <= credential.sign_count:
        raise PasskeyError("签名计数器未增长，疑似凭证被复制")

    public = parse_cose_key(_b64url_decode(credential.public_key))
    signed = auth_raw + hashlib.sha256(client_data_json.encode("utf-8")).digest()
    try:
        public.verify(_b64url_decode(signature), signed,
                      ec.ECDSA(hashes.SHA256()))
    except Exception as exc:  # noqa: BLE001 - 验签失败统一给同一句
        raise PasskeyError("签名校验失败") from exc
    return auth.sign_count


# ---------------------------------------------------------------- 挑战存储


class Challenges:
    """一次性挑战：5 分钟过期，用过即删。

    进程内存态：重启后未完成的注册/登录会失败一次，用户重试即可——
    比落盘简单，也不会把"半截凭证"留在磁盘上。
    """

    def __init__(self, ttl: float = CHALLENGE_TTL) -> None:
        self.ttl = ttl
        self._lock = __import__("threading").Lock()
        self._items: dict[str, tuple[str, str, float]] = {}   # challenge -> (user_id, kind, ts)

    def issue(self, user_id: str, kind: str) -> str:
        challenge = b64url_encode(secrets.token_bytes(32))
        with self._lock:
            now = time.time()
            self._items = {k: v for k, v in self._items.items() if now - v[2] <= self.ttl}
            self._items[challenge] = (user_id, kind, now)
        return challenge

    def consume(self, challenge: str, kind: str) -> str | None:
        """校验并消费。返回 user_id；不匹配/过期返回 None。"""
        with self._lock:
            item = self._items.pop(challenge, None)
        if item is None:
            return None
        user_id, item_kind, ts = item
        if item_kind != kind or time.time() - ts > self.ttl:
            return None
        return user_id
