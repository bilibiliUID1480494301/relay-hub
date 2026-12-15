"""外部用户库对接：对方自己暴露 HTTP API，我们只做出站请求。

**边界（硬约定，别偷偷扩）**
  * 只出站 HTTP/JSON。**不做 SQL / 文件 / LDAP 直连**，也不接受对方把数据库
    连接串塞进来——要接数据库，请对方在他们那边包一层 API。理由很实际：
    直连要存对方的库凭据、要跟对方的表结构耦合、出错面比 HTTP 大一个量级，
    而这个功能的收益只是「少一个账号系统」。
  * 密码只出不进：请求体里带明文密码是对方 API 的约定，但我们**不落盘、
    不写日志、不进审计**（审计只记用户名与源名）。
  * 默认 fail-closed：源超时 / 5xx / 返回不是 JSON = 不放行。对外统一回
    「用户名或密码错误」，避免把「外部库挂了」当成撞库探测信号；运维视角
    的区分走 status()（面板展示），不走登录响应。

**两种模式**
  * `validate`：登录时单点校验，成功即把它落成本地「影子账号」（只读镜像，
    密码哈希留空，永远验不过本地密码——下次登录必然再走外部库）。
  * `sync`：手动/定时拉全量用户表，对齐影子账号的启用状态/分组/额度，
    方便站长在用户列表里提前看到人、预先发令牌。
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .atomicio import ensure_private, write_json_atomic

UA = "relayhub-extern/1"
MODES = ("validate", "sync")
METHODS = ("POST", "GET")
MAX_TIMEOUT = 30.0
MAX_CACHE_TTL = 3600
MAX_ROWS = 20000          # sync 一次最多收多少行，防对方返回无边界数据
_BODY_LIMIT = 512 * 1024  # 响应体上限（用户列表够用）
_UNAVAILABLE = "__unavailable__"  # 缓存里标记「源故障」的 reason 前缀


class ExternalError(RuntimeError):
    """源不可用：网络 / 超时 / 非 JSON / 结构不符。调用方一律 fail-closed。"""


class ExternalRejected(ExternalError):
    """对方明确拒绝（HTTP 401/403）。语义上是「凭据不对」，不是「库挂了」。"""


def _dig(data: Any, path: str) -> Any:
    """点路径取值；空串 = 整个对象。"""
    current = data
    for part in [seg for seg in str(path or "").split(".") if seg]:
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
        if current is None:
            return None
    return current


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value if value is not None else "").strip().lower()
    return text in ("1", "true", "yes", "ok", "success", "pass", "valid")


def _num(value: Any) -> float | None:
    try:
        if value is None or value == "" or isinstance(value, bool):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _digest(username: str, password: str) -> str:
    return hashlib.sha256(f"{username}\x00{password}".encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class ExternalIdentity:
    """外部库给出的一个身份（已按字段映射归一）。"""

    ok: bool = False
    user_id: str = ""
    name: str = ""
    group: str = ""
    quota: float | None = None
    enabled: bool = True
    reason: str = ""          # 仅内部/审计用，不回给客户端

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Source:
    """一个外部用户库源。字段名 = 我们和对方约定的「线上协议」。"""

    source_id: str
    label: str = ""
    enabled: bool = True
    mode: str = "validate"
    endpoint: str = ""
    method: str = "POST"
    timeout: float = 6.0
    cache_ttl: int = 60
    # True = 本站账号由外部库统一管理：关闭自助注册、影子账号不许改本地密码
    authoritative: bool = False
    # 出站鉴权（我们 → 对方）：静态头，例如 Authorization: Bearer xxx
    auth_header: str = ""
    auth_value: str = ""
    # 请求字段名
    username_field: str = "username"
    password_field: str = "password"
    # 响应映射（点路径）。ok_field 为空 = HTTP 2xx 即通过
    ok_field: str = "ok"
    ok_value: str = ""
    id_field: str = "user.id"
    name_field: str = "user.name"
    group_field: str = "user.group"
    quota_field: str = "user.quota"
    enabled_field: str = "user.enabled"
    list_path: str = "users"     # sync 模式下列表所在路径

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ExternalError(f"模式只能是 {MODES}")
        if self.method not in METHODS:
            raise ExternalError(f"方法只能是 {METHODS}")
        endpoint = str(self.endpoint or "").strip()
        if endpoint and not endpoint.startswith(("http://", "https://")):
            raise ExternalError("端点必须以 http:// 或 https:// 开头")
        if self.enabled and not endpoint:
            raise ExternalError("端点不能为空")
        try:
            self.timeout = min(MAX_TIMEOUT, max(1.0, float(self.timeout)))
        except (TypeError, ValueError):
            self.timeout = 6.0
        try:
            self.cache_ttl = min(MAX_CACHE_TTL, max(0, int(self.cache_ttl)))
        except (TypeError, ValueError):
            self.cache_ttl = 60
        self.method = self.method.upper()

    # -- 出站凭据不外泄 -----------------------------------------------------
    def auth_hint(self) -> str:
        value = str(self.auth_value or "")
        if not value:
            return ""
        return "…" + value[-4:] if len(value) > 8 else "…"

    def to_public(self) -> dict[str, Any]:
        data = asdict(self)
        data["auth_value"] = ""            # 永不回明文
        data["auth_hint"] = self.auth_hint()
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Source":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (raw or {}).items() if k in known})


@dataclass(frozen=True)
class ValidateResult:
    handled: bool = False        # 有启用的 validate 源参与了判定
    ok: bool = False
    source: Source | None = None
    identity: ExternalIdentity | None = None
    unavailable: bool = False    # 参与判定的源全部故障（fail-closed）


class ExternalDirectory:
    """源配置 + 校验缓存 + 运行状态。

    和 policy/tokens 同一套纪律：数据面每请求看指纹热加载（改完下一个请求
    即生效），配置文件原子写（0600，里面有出站凭据）。
    """

    def __init__(self, path: Path | None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._fp: Any = self._fingerprint()
        self._sources: list[Source] = []
        self._cache: dict[tuple[str, str], tuple[float, ExternalIdentity]] = {}
        self._status: dict[str, dict[str, Any]] = {}
        self._load()

    # -- 落盘 / 热加载 ------------------------------------------------------
    def _fingerprint(self) -> Any:
        if self.path is None:
            return None
        try:
            stat = self.path.stat()
            return (stat.st_mtime_ns, stat.st_size)
        except OSError:
            return None

    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            self._sources = []
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # 文件半截/坏掉时保持上一份内存态：宁可少认几个外部用户，
            # 也不要因为读盘失败就把所有外部用户放进来（fail-closed）。
            return
        rows = raw.get("sources") if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            return
        fresh: list[Source] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                fresh.append(Source.from_dict(row))
            except (ExternalError, TypeError):
                continue
        self._sources = fresh

    def sources(self) -> list[Source]:
        fp = self._fingerprint()
        if fp != self._fp:
            with self._lock:
                if self._fingerprint() != self._fp:
                    self._load()
                    self._fp = self._fingerprint()
                    self._cache.clear()
        return list(self._sources)

    def find(self, source_id: str) -> Source | None:
        for src in self.sources():
            if src.source_id == source_id:
                return src
        return None

    def save(self, sources: list[Source]) -> None:
        if self.path is None:
            raise ExternalError("没有配置路径，无法保存")
        payload = {"sources": [asdict(src) for src in sources]}
        write_json_atomic(self.path, payload)
        ensure_private(self.path)
        with self._lock:
            self._sources = list(sources)
            self._fp = self._fingerprint()
            self._cache.clear()

    def upsert(self, source: Source) -> Source:
        current = [s for s in self.sources() if s.source_id != source.source_id]
        current.append(source)
        self.save(current)
        return source

    def delete(self, source_id: str) -> bool:
        current = self.sources()
        kept = [s for s in current if s.source_id != source_id]
        if len(kept) == len(current):
            return False
        self.save(kept)
        with self._lock:
            self._status.pop(source_id, None)
        return True

    # -- 出站请求 -----------------------------------------------------------
    def _request(self, source: Source, payload: dict[str, Any]) -> Any:
        url = source.endpoint
        headers = {"Accept": "application/json", "User-Agent": UA}
        if source.auth_header:
            headers[source.auth_header] = source.auth_value
        if source.method == "GET":
            joiner = "&" if "?" in url else "?"
            if payload:
                url = f"{url}{joiner}{urllib.parse.urlencode(payload)}"
            request = urllib.request.Request(url, headers=headers, method="GET")
        else:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=source.timeout) as response:
                raw = response.read(_BODY_LIMIT)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace")[:120]
            except OSError:
                pass
            if exc.code in (401, 403):
                raise ExternalRejected(f"HTTP {exc.code}") from exc
            raise ExternalError(f"HTTP {exc.code}{('：' + detail) if detail else ''}") from exc
        except ExternalError:
            raise
        except Exception as exc:  # noqa: BLE001 - 网络层异常种类太多，统一归为「不可用」
            raise ExternalError(f"{type(exc).__name__}: {exc}") from exc
        finally:
            self._note_latency(source.source_id, (time.monotonic() - started) * 1000)
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExternalError("返回不是 JSON") from exc

    def _note_latency(self, source_id: str, ms: float) -> None:
        with self._lock:
            entry = self._status.setdefault(source_id, {})
            entry["last_ms"] = round(ms, 1)

    def _note(self, source_id: str, ok: bool, reason: str = "") -> None:
        with self._lock:
            entry = self._status.setdefault(source_id, {})
            entry["last_ok"] = ok
            entry["last_at"] = round(time.time(), 3)
            entry["last_reason"] = "" if ok else reason[:160]
            entry["fails"] = 0 if ok else int(entry.get("fails") or 0) + 1
            if ok:
                entry["last_success_at"] = round(time.time(), 3)

    def status(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            data = {k: dict(v) for k, v in self._status.items()}
            data["__cache__"] = {"entries": len(self._cache)}
        return data

    # -- 字段映射 -----------------------------------------------------------
    def _identity(self, source: Source, data: Any, *, require_ok: bool = True) -> ExternalIdentity:
        if source.ok_field:
            raw_ok = _dig(data, source.ok_field)
            if source.ok_value:
                ok = str(raw_ok).strip().lower() == source.ok_value.strip().lower()
            else:
                ok = _truthy(raw_ok)
        else:
            ok = True
        if require_ok and not ok:
            reason = str(_dig(data, "error") or _dig(data, "message") or "外部库判定不通过")
            return ExternalIdentity(ok=False, reason=reason[:120])
        user_id = str(_dig(data, source.id_field) or "").strip()
        name = str(_dig(data, source.name_field) or "").strip()
        if require_ok and not user_id:
            raise ExternalError("响应缺少用户 ID（字段映射不对？）")
        raw_enabled = _dig(data, source.enabled_field) if source.enabled_field else None
        enabled = True if raw_enabled is None else _truthy(raw_enabled)
        return ExternalIdentity(
            ok=True,
            user_id=user_id,
            name=name,
            group=str(_dig(data, source.group_field) or "").strip(),
            quota=_num(_dig(data, source.quota_field)),
            enabled=enabled,
        )

    # -- 校验（登录用）-----------------------------------------------------
    def validate(self, username: str, password: str) -> ValidateResult:
        sources = [s for s in self.sources() if s.enabled and s.mode == "validate"]
        if not sources:
            return ValidateResult()
        key_prefix = _digest(username, password)
        failures = 0
        for source in sources:
            key = (source.source_id, key_prefix)
            cached = self._cache.get(key)
            if cached and cached[0] > time.time():
                identity = cached[1]
                if identity.ok:
                    return ValidateResult(True, True, source, identity)
                if identity.reason.startswith(_UNAVAILABLE):
                    failures += 1
                continue
            try:
                data = self._request(
                    source,
                    {source.username_field: username, source.password_field: password},
                )
                identity = self._identity(source, data)
            except ExternalRejected as exc:
                # 凭据不对：短缓存，避免对方被同一份错密码反复打
                identity = ExternalIdentity(ok=False, reason=str(exc))
                self._remember(key, identity, min(source.cache_ttl, 15))
                self._note(source.source_id, False, str(exc))
                continue
            except ExternalError as exc:
                failures += 1
                self._note(source.source_id, False, str(exc))
                unavailable = ExternalIdentity(ok=False, reason=f"{_UNAVAILABLE} {exc}")
                self._remember(key, unavailable, min(source.cache_ttl, 10))
                continue
            self._remember(key, identity, source.cache_ttl if identity.ok else min(source.cache_ttl, 15))
            self._note(source.source_id, identity.ok, identity.reason)
            if identity.ok:
                return ValidateResult(True, True, source, identity)
        return ValidateResult(handled=True, ok=False, unavailable=failures == len(sources))

    def _remember(self, key: tuple[str, str], identity: ExternalIdentity, ttl: int) -> None:
        if ttl <= 0:
            return
        with self._lock:
            self._cache[key] = (time.time() + ttl, identity)
            if len(self._cache) > 4096:
                now = time.time()
                self._cache = {k: v for k, v in self._cache.items() if v[0] > now}

    def validate_one(self, source: Source, username: str, password: str) -> ExternalIdentity:
        """面板「测试」按钮：直连一次，不读不写缓存。"""
        data = self._request(
            source, {source.username_field: username, source.password_field: password}
        )
        identity = self._identity(source, data)
        self._note(source.source_id, identity.ok, identity.reason)
        return identity

    # -- 全量同步 -----------------------------------------------------------
    def fetch_all(self, source: Source) -> list[ExternalIdentity]:
        data = self._request(source, {})
        rows = _dig(data, source.list_path) if source.list_path else data
        if isinstance(rows, dict):
            rows = list(rows.values())
        if not isinstance(rows, list):
            raise ExternalError(f"列表路径 {source.list_path or '(root)'} 没取到数组")
        out: list[ExternalIdentity] = []
        for row in rows[:MAX_ROWS]:
            if not isinstance(row, dict):
                continue
            try:
                identity = self._identity(source, row, require_ok=False)
            except ExternalError:
                continue
            if identity.user_id:
                out.append(identity)
        self._note(source.source_id, True)
        return out


def new_source_id(label: str = "") -> str:
    """给新源一个稳定可读的 id（面板可改，创建时自动生成）。

    只允许 ASCII：id 会进 URL 路径（DELETE /api/extern/<id>），中文要转义
    才能发出去，客户端/代理各处理不一致，干脆在源头就不产生。
    """
    base = "".join(
        ch for ch in str(label or "").strip().lower()
        if ch.isascii() and (ch.isalnum() or ch in "-_")
    )
    return (base[:24] or "extern") + "-" + hashlib.sha1(str(time.time()).encode()).hexdigest()[:6]
