"""外部用户库对接测试。

三条要钉死的边界：
  * 只出站 HTTP（这里用一个假的外部账号系统当对端）；
  * 校验通过 → 本地只落「影子账号」，密码哈希必须为空（下次必然再问外部库）；
  * 源故障一律 fail-closed（不可用 ≠ 密码错），且错误信息不回给登录接口。
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest

from relayhub.gateway.admin import AdminServer
from relayhub.gateway.extern_users import ExternalDirectory, Source
from relayhub.gateway.service import RelayServer, demo_router
from relayhub.gateway.tokens import TokenStore
from relayhub.gateway.users import UserPool

EXTERN_USERS: dict[str, dict[str, Any]] = {
    "zhang": {"id": "u-1", "password": "pw-zhang", "group": "vip", "quota": 500},
    "li": {"id": "u-2", "password": "pw-li", "group": "", "quota": None},
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:  # noqa: D401 - 静音
        return

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = {}
        self.server.hits += 1  # type: ignore[attr-defined]
        auth = self.headers.get("Authorization") or ""
        if self.path == "/validate":
            if auth != "Bearer s3cret-out":
                self._json(401, {"error": "bad client credential"})
                return
            user = EXTERN_USERS.get(str(body.get("username") or ""))
            if user and body.get("password") == user["password"]:
                self._json(200, {
                    "ok": True,
                    "user": {
                        "id": user["id"],
                        "name": body.get("username"),
                        "group": user["group"],
                        "quota": user["quota"],
                        "enabled": True,
                        "password": "should-not-be-used",  # 对方多回字段也不能混进本地
                    },
                })
            else:
                self._json(200, {"ok": False, "error": "账号或密码不对"})
            return
        if self.path == "/boom":
            self._json(500, {"error": "upstream exploded"})
            return
        if self.path == "/slow":
            time.sleep(1.5)
            self._json(200, {"ok": True})
            return
        self._json(404, {"error": "no such path"})

    def do_GET(self) -> None:  # noqa: N802
        self.server.hits += 1  # type: ignore[attr-defined]
        if self.path.startswith("/list"):
            self._json(200, {"code": 0, "users": [
                {"uid": "u-1", "uname": "zhang", "ugroup": "vip", "uquota": 500, "ustate": 1},
                {"uid": "u-2", "uname": "li", "ugroup": "", "uquota": None, "ustate": 0},
                {"uid": "u-3", "uname": "wang", "ugroup": "default", "uquota": 100, "ustate": 1},
            ]})
            return
        if self.path.startswith("/empty"):
            self._json(200, {"code": 0, "users": []})
            return
        if self.path == "/garbage":
            raw = b"<html>not json</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self._json(404, {"error": "no such path"})


class _FakeExternal:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.hits = 0  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def hits(self) -> int:
        return int(self.server.hits)  # type: ignore[attr-defined]


@pytest.fixture
def external() -> Iterator[_FakeExternal]:
    fake = _FakeExternal()
    try:
        yield fake
    finally:
        fake.close()


def _source(endpoint: str, **kwargs: Any) -> Source:
    base: dict[str, Any] = {
        "source_id": "corp",
        "label": "公司统一账号",
        "endpoint": endpoint,
        "auth_header": "Authorization",
        "auth_value": "Bearer s3cret-out",
    }
    base.update(kwargs)
    return Source.from_dict(base)


def _directory(tmp_path: Path, source: Source) -> ExternalDirectory:
    path = tmp_path / "extern_users.json"
    directory = ExternalDirectory(path)
    directory.save([source])
    return directory


# ---------------------------------------------------------------- 单元：校验


def test_validate_maps_fields(tmp_path: Path, external: _FakeExternal) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/validate"))
    verdict = directory.validate("zhang", "pw-zhang")
    assert verdict.handled and verdict.ok
    identity = verdict.identity
    assert identity is not None
    assert identity.user_id == "u-1"
    assert identity.group == "vip"
    assert identity.quota == 500.0
    assert identity.enabled is True
    # 对方多回的字段（比如 password）不会被带进本地身份
    assert "password" not in identity.to_dict()


def test_validate_is_cached(tmp_path: Path, external: _FakeExternal) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/validate", cache_ttl=60))
    assert directory.validate("zhang", "pw-zhang").ok
    hits = external.hits
    assert directory.validate("zhang", "pw-zhang").ok
    assert external.hits == hits, "缓存期内不该再打外部库"


def test_wrong_password_is_rejected_not_unavailable(
    tmp_path: Path, external: _FakeExternal
) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/validate"))
    verdict = directory.validate("zhang", "wrong-password")
    assert verdict.handled and not verdict.ok
    assert verdict.unavailable is False


def test_source_down_is_fail_closed(tmp_path: Path, external: _FakeExternal) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/boom"))
    verdict = directory.validate("zhang", "pw-zhang")
    assert verdict.handled and not verdict.ok
    assert verdict.unavailable is True


def test_bad_client_credential_counts_as_rejected(
    tmp_path: Path, external: _FakeExternal
) -> None:
    """401 = 对方拒绝（凭据/客户端授权不对），不能当成「库挂了」放行。"""
    directory = _directory(
        tmp_path, _source(f"{external.base}/validate", auth_value="Bearer wrong")
    )
    verdict = directory.validate("zhang", "pw-zhang")
    assert not verdict.ok and verdict.unavailable is False


def test_timeout_is_unavailable(tmp_path: Path, external: _FakeExternal) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/slow", timeout=1.0))
    verdict = directory.validate("zhang", "pw-zhang")
    assert verdict.unavailable is True


def test_non_json_is_unavailable(tmp_path: Path, external: _FakeExternal) -> None:
    directory = _directory(tmp_path, _source(f"{external.base}/garbage"))
    assert directory.validate("zhang", "pw-zhang").unavailable is True


def test_no_source_configured_means_unhandled(tmp_path: Path) -> None:
    directory = ExternalDirectory(tmp_path / "missing.json")
    verdict = directory.validate("zhang", "pw-zhang")
    assert verdict.handled is False and not verdict.ok


def test_source_file_hides_outbound_credential(tmp_path: Path) -> None:
    directory = _directory(tmp_path, _source("https://sso.example.com/validate"))
    saved = json.loads((tmp_path / "extern_users.json").read_text(encoding="utf-8"))
    assert saved["sources"][0]["auth_value"] == "Bearer s3cret-out"  # 盘上要有（要发出去）
    public = directory.sources()[0].to_public()
    assert public["auth_value"] == ""            # 接口永不回明文
    assert public["auth_hint"].endswith("-out")


def test_endpoint_must_be_http(tmp_path: Path) -> None:
    from relayhub.gateway.extern_users import ExternalError

    with pytest.raises(ExternalError):
        Source.from_dict({"source_id": "x", "endpoint": "sso.example.com/validate"})
    with pytest.raises(ExternalError):
        Source.from_dict({"source_id": "x", "endpoint": "https://a/b", "mode": "sql"})


# ---------------------------------------------------------------- 登录链路


@contextmanager
def _relay(tmp_path: Path, source: Source, *, allow_register: bool = False) -> Iterator[str]:
    import relayhub.paths as paths

    saved = (paths.users_path, paths.redeem_codes_path, paths.extern_users_path)
    paths.users_path = lambda: tmp_path / "users.json"          # type: ignore[assignment]
    paths.redeem_codes_path = lambda: tmp_path / "codes.json"   # type: ignore[assignment]
    paths.extern_users_path = lambda: tmp_path / "extern_users.json"  # type: ignore[assignment]
    directory = ExternalDirectory(tmp_path / "extern_users.json")
    directory.save([source])
    pool = UserPool.load(tmp_path / "users.json")
    pool.allow_register = allow_register
    pool.save(tmp_path / "users.json")
    server = RelayServer(
        ("127.0.0.1", 0),
        demo_router(),
        api_key=None,
        event_delay=0.0,
        tokens=TokenStore(tmp_path / "tokens.json"),
        extern=directory,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        paths.users_path, paths.redeem_codes_path, paths.extern_users_path = saved  # type: ignore[assignment]


def _post(base: str, path: str, body: dict[str, Any]) -> tuple[int, Any, dict[str, str]]:
    data = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(f"{base}{path}", data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode()), dict(response.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = raw
        return exc.code, payload, dict(exc.headers)


def test_external_login_provisions_shadow_once(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _relay(tmp_path, _source(f"{external.base}/validate", cache_ttl=0)) as base:
        status, body, headers = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 200 and body["ok"], body
        assert "Set-Cookie" in headers

        pool = UserPool.load(tmp_path / "users.json")
        shadows = [u for u in pool.users if u.extern_source == "corp"]
        assert len(shadows) == 1
        shadow = shadows[0]
        assert shadow.extern_uid == "u-1"
        assert shadow.password_hash == ""      # 本地永远验不过
        assert shadow.group == "vip"
        assert shadow.quota == 500.0

        # 再登一次：不重复建号，额度按外部最新值刷新
        status, body, _ = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 200, body
        pool = UserPool.load(tmp_path / "users.json")
        assert len([u for u in pool.users if u.extern_source == "corp"]) == 1


def test_external_login_wrong_password_is_401(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _relay(tmp_path, _source(f"{external.base}/validate")) as base:
        status, body, _ = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "nope"}
        )
        assert status == 401
        assert "用户名或密码错误" in str(body.get("error"))
        assert not (tmp_path / "users.json").read_text(encoding="utf-8").count("extern_source")


def test_source_down_returns_503_not_500(tmp_path: Path, external: _FakeExternal) -> None:
    with _relay(tmp_path, _source(f"{external.base}/boom")) as base:
        status, body, _ = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 503
        assert "暂时不可用" in str(body.get("error"))


def test_authoritative_source_blocks_local_register(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _relay(
        tmp_path,
        _source(f"{external.base}/validate", authoritative=True),
        allow_register=True,
    ) as base:
        status, body, _ = _post(
            base, "/api/auth/register", {"username": "newbie", "password": "password8"}
        )
        assert status == 403
        assert "外部用户库" in str(body.get("error"))


def test_shadow_user_cannot_change_local_password(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _relay(tmp_path, _source(f"{external.base}/validate", cache_ttl=0)) as base:
        status, _body, headers = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 200
        sid = headers["Set-Cookie"].split("rh_session=")[1].split(";")[0]
        request = urllib.request.Request(
            f"{base}/api/user/password",
            data=json.dumps({"old_password": "pw-zhang", "new_password": "whatever9"}).encode(),
            method="POST",
        )
        request.add_header("Content-Type", "application/json")
        request.add_header("Cookie", f"rh_session={sid}")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        assert status == 400


# ---------------------------------------------------------------- 全量同步 + 管理面


def test_sync_fetch_all_maps_list(tmp_path: Path, external: _FakeExternal) -> None:
    source = _source(f"{external.base}/list", mode="sync", method="GET", list_path="users")
    source = Source.from_dict({
        **source.to_public(), "auth_value": "Bearer s3cret-out",
        "id_field": "uid", "name_field": "uname", "group_field": "ugroup",
        "quota_field": "uquota", "enabled_field": "", "ok_field": "code", "ok_value": "0",
    })
    directory = _directory(tmp_path, source)
    rows = directory.fetch_all(source)
    assert [r.user_id for r in rows] == ["u-1", "u-2", "u-3"]
    assert rows[0].group == "vip"
    assert rows[1].quota is None


@contextmanager
def _admin(tmp_path: Path) -> Iterator[str]:
    server = AdminServer(
        ("127.0.0.1", 0),
        tmp_path / "pool.json",
        None,
        audit_path=tmp_path / "audit.jsonl",
        tokens_path=tmp_path / "tokens.json",
        requests_log_path=tmp_path / "requests.jsonl",
        users_path=tmp_path / "users.json",
        extern_path=tmp_path / "extern_users.json",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _call(base: str, method: str, path: str, body: dict[str, Any] | None = None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{base}{path}", data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw


def test_admin_extern_crud_test_and_sync(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _admin(tmp_path) as base:
        status, created = _call(base, "POST", "/api/extern", {
            "label": "公司库",
            "mode": "validate",
            "endpoint": f"{external.base}/validate",
            "auth_header": "Authorization",
            "auth_value": "Bearer s3cret-out",
            "cache_ttl": 0,
        })
        assert status == 200 and len(created["sources"]) == 1, created
        source_id = created["sources"][0]["source_id"]
        assert created["sources"][0]["auth_value"] == ""  # 不回明文

        # 编辑时留空出站头值 = 不改（面板不回显，不能因此把凭据清掉）
        status, edited = _call(base, "POST", "/api/extern", {
            "source_id": source_id, "label": "公司库（改名）", "auth_value": ""
        })
        assert status == 200
        saved = json.loads((tmp_path / "extern_users.json").read_text(encoding="utf-8"))
        assert saved["sources"][0]["auth_value"] == "Bearer s3cret-out"

        # 连通性测试：只回映射结果
        status, tested = _call(base, "POST", "/api/extern/test", {
            "source_id": source_id, "username": "zhang", "password": "pw-zhang"
        })
        assert status == 200 and tested["user_id"] == "u-1", tested

        # 改成 sync 源 → 拉全量 → 落影子账号 + 源里消失的会被停用
        status, _ = _call(base, "POST", "/api/extern", {
            "source_id": source_id, "mode": "sync", "method": "GET",
            "endpoint": f"{external.base}/list", "list_path": "users",
            "id_field": "uid", "name_field": "uname", "group_field": "ugroup",
            "quota_field": "uquota", "enabled_field": "", "ok_field": "code",
            "ok_value": "0",
        })
        assert status == 200
        status, synced = _call(base, "POST", "/api/extern/sync", {"source_id": source_id})
        assert status == 200, synced
        assert synced["stats"]["created"] == 3
        pool = UserPool.load(tmp_path / "users.json")
        assert sorted(u.extern_uid for u in pool.users) == ["u-1", "u-2", "u-3"]

        # 再同步一次：不重复建号
        status, again = _call(base, "POST", "/api/extern/sync", {"source_id": source_id})
        assert status == 200 and again["stats"]["created"] == 0
        assert again["stats"]["updated"] == 3

        status, removed = _call(base, "DELETE", f"/api/extern/{source_id}")
        assert status == 200 and removed["sources"] == []


def test_admin_extern_test_rejects_bad_password(
    tmp_path: Path, external: _FakeExternal
) -> None:
    with _admin(tmp_path) as base:
        status, created = _call(base, "POST", "/api/extern", {
            "label": "公司库",
            "endpoint": f"{external.base}/validate",
            "auth_header": "Authorization",
            "auth_value": "Bearer s3cret-out",
        })
        source_id = created["sources"][0]["source_id"]
        status, tested = _call(base, "POST", "/api/extern/test", {
            "source_id": source_id, "username": "zhang", "password": "nope"
        })
        assert status == 200
        assert tested["ok"] is False and "账号或密码不对" in tested["reason"]


def test_sync_refuses_empty_list(tmp_path: Path, external: _FakeExternal) -> None:
    """对方接口改坏/分页没配全时返回空表——不能照单把影子账号全停用。"""
    with _admin(tmp_path) as base:
        status, created = _call(base, "POST", "/api/extern", {
            "label": "公司库", "mode": "sync", "method": "GET",
            "endpoint": f"{external.base}/empty", "list_path": "users",
            "id_field": "uid", "name_field": "uname", "ok_field": "code", "ok_value": "0",
        })
        assert status == 200
        source_id = created["sources"][0]["source_id"]
        status, body = _call(base, "POST", "/api/extern/sync", {"source_id": source_id})
        assert status == 409
        assert "空的" in str(body.get("error"))


def test_locally_disabled_shadow_cannot_login(
    tmp_path: Path, external: _FakeExternal
) -> None:
    """站长手工停用的影子账号，外部库说「他还在」也不能被一次登录悄悄复活。"""
    with _relay(tmp_path, _source(f"{external.base}/validate", cache_ttl=0)) as base:
        status, _body, _ = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 200

        pool = UserPool.load(tmp_path / "users.json")
        shadow = next(u for u in pool.users if u.extern_source == "corp")
        shadow.enabled = False
        pool.save(tmp_path / "users.json")

        status, body, _ = _post(
            base, "/api/auth/login", {"username": "zhang", "password": "pw-zhang"}
        )
        assert status == 401, body
        pool = UserPool.load(tmp_path / "users.json")
        assert next(u for u in pool.users if u.extern_source == "corp").enabled is False

def test_get_extern_state_via_admin(tmp_path: Path) -> None:
    """面板打开页签靠 GET /api/extern 拉状态：只写 POST 测试会漏掉读路由。"""
    with _admin(tmp_path) as base:
        status, state = _call(base, "GET", "/api/extern")
        assert status == 200, state
        assert "sources" in state and "shadow_users" in state
