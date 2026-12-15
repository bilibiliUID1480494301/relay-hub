# -*- coding: utf-8 -*-
"""管理面四个缺口：Request ID 对账 / 审计导出 / 自删与最后管理员守卫 / 改密 UI。"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from relayhub.gateway.admin import AdminServer
from tests.support import gateway_for


def _admin(tmp_path: Path, monkeypatch=None):
    # 隔离注意：paths.users_path() 在 import 时就固化了，事后 setenv 无效——
    # 必须直接改 server.users_path（请求期才读），否则测试会写进真实用户库。
    server = AdminServer(("127.0.0.1", 0), tmp_path / "pool.json", token="adm",
                         audit_path=tmp_path / "audit.jsonl")
    server.users_path = tmp_path / "users.json"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _call(url: str, *, method: str = "GET", body: dict | None = None,
          headers: dict | None = None):
    request = urllib.request.Request(
        url, data=json.dumps(body).encode() if body is not None else None,
        method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}"), dict(exc.headers)


def test_owner_guards_on_user_accounts(tmp_path: Path) -> None:
    server, base = _admin(tmp_path)
    try:
        # 站长（token）建两个管理员
        st, body, _ = _call(base + "/api/users", method="POST",
                            headers={"X-Admin-Token": "adm"},
                            body={"username": "boss", "password": "password123",
                                  "role": "admin", "scopes": ["role:grant"]})
        assert st == 200, body
        _call(base + "/api/users", method="POST", headers={"X-Admin-Token": "adm"},
              body={"username": "aide", "password": "password123", "role": "admin"})
        # boss 自己登录，然后删自己 → 拒绝
        st, body, _ = _call(base + "/login", method="POST",
                            body={"username": "boss", "password": "password123"})
        assert st == 200
        sid = body.get("session") or ""
        assert sid, "登录响应必须带 session"
        boss_id = _uid(server, "boss")
        st, body, _ = _call(base + f"/api/users/{boss_id}", method="DELETE",
                            headers={"X-Admin-Session": sid})
        assert st == 400, body
        assert "不能删除自己" in body.get("error", "")
        # boss（非站长，但持 role:grant scope）删 aide → 守卫拒绝
        st, body, _ = _call(base + f"/api/users/{_uid(server, 'aide')}",
                            method="DELETE", headers={"X-Admin-Session": sid})
        assert st == 403, body
        assert "只有站长" in body.get("error", "")
        # 站长删 aide → 200（还剩 boss 一个管理员）
        st, _, _ = _call(base + f"/api/users/{_uid(server, 'aide')}", method="DELETE",
                         headers={"X-Admin-Token": "adm"})
        assert st == 200
        # 站长删 boss（最后一个管理员）→ 拒绝
        st, body, _ = _call(base + f"/api/users/{boss_id}", method="DELETE",
                            headers={"X-Admin-Token": "adm"})
        assert st == 400, body
        assert "至少要保留" in body.get("error", "")
        # 站长停用 boss（最后一个启用的管理员）→ 拒绝
        st, body, _ = _call(base + f"/api/users/{boss_id}", method="PUT",
                            headers={"X-Admin-Token": "adm"}, body={"enabled": False})
        assert st == 400, body
    finally:
        server.shutdown()
        server.server_close()


def _sid(login_body: dict) -> str:
    return login_body.get("session") or ""


def _uid(server, username: str) -> str:
    from relayhub.gateway.users import UserPool
    pool = UserPool.load(Path(server.users_path))
    return next(u for u in pool.users if u.username == username).user_id


def test_audit_export_downloads_jsonl(tmp_path: Path) -> None:
    server, base = _admin(tmp_path)
    try:
        _call(base + "/login", method="POST", body={"token": "adm"})
        # 先产生一条审计（建用户会记 user.create）
        _call(base + "/api/users", method="POST", headers={"X-Admin-Token": "adm"},
              body={"username": "tester", "password": "password123"})
        # user.update 落审计（建号本身不落——只记后续变更）
        uid = _uid(server, "tester")
        _call(base + f"/api/users/{uid}", method="PUT", headers={"X-Admin-Token": "adm"},
              body={"quota": 5})
        st, _, headers = _call(base + "/api/audit/export",
                               headers={"X-Admin-Token": "adm"})
        assert st == 200
        assert "audit" in headers.get("Content-Disposition", "")
    finally:
        server.shutdown()
        server.server_close()


def test_anthropic_error_body_carries_request_id(tmp_path: Path) -> None:
    from relayhub.gateway.pool import KeyPool
    from relayhub.gateway.router import KeyPoolRouter

    router = KeyPoolRouter(KeyPool([]))  # 无渠道：任何模型都 404
    with gateway_for(router) as base:
        request = urllib.request.Request(
            base + "/v1/messages", data=json.dumps(
                {"model": "nope", "max_tokens": 8,
                 "messages": [{"role": "user", "content": "hi"}]}).encode(),
            method="POST", headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(request, timeout=10)
            raise AssertionError("应当 404")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
            body = json.loads(exc.read())
            rid = body["error"].get("request_id")
            assert rid, f"错误体缺 request_id：{body}"
            assert exc.headers.get("X-Request-ID") == rid


def test_scopes_grant_roundtrip(tmp_path: Path) -> None:
    """「设置权限」：站长给管理员逐项授予 scope，登录会话即生效。

    会话里缓存的是登录时的 scopes——改完必须踢掉旧会话，否则权限改了
    却"看起来没生效"（要等 token 过期才发现）。
    """
    server, base = _admin(tmp_path)
    try:
        H = {"X-Admin-Token": "adm"}
        _call(base + "/api/users", method="POST", headers=H,
              body={"username": "boss", "password": "password123", "role": "admin"})
        st, body, _ = _call(base + "/login", method="POST",
                            body={"username": "boss", "password": "password123"})
        sid = body["session"]
        # 未授权前：写操作被 scope 层拦
        st, _, _ = _call(base + "/api/keys", method="PUT", headers={"X-Admin-Session": sid},
                         body={})
        assert st == 403
        # 站长授予 channel:write
        st, state, _ = _call(base + "/api/users", method="GET", headers=H)
        boss = next(u for u in state["users"] if u["username"] == "boss")
        st, state, _ = _call(base + f"/api/users/{boss['user_id']}", method="PUT",
                             headers=H, body={"scopes": ["channel:write"]})
        assert st == 200
        assert boss_scopes(state) == ["channel:write"]
        # 旧会话已被踢：再带旧 sid → 401
        st, _, _ = _call(base + "/api/users", method="GET",
                         headers={"X-Admin-Session": sid})
        assert st == 401
        # 重新登录 → 新会话带 channel:write，写操作放行
        st, body, _ = _call(base + "/login", method="POST",
                            body={"username": "boss", "password": "password123"})
        st, _, _ = _call(base + "/api/keys", method="PUT",
                         headers={"X-Admin-Session": body["session"]}, body={})
        assert st != 403, "授权后写操作不应再被 scope 层拦"
        # 非法 scope 名 → 400
        st, body, _ = _call(base + f"/api/users/{boss['user_id']}", method="PUT",
                            headers=H, body={"scopes": ["made:up"]})
        assert st == 400 and "未知权限项" in body.get("error", "")
    finally:
        server.shutdown()
        server.server_close()


def boss_scopes(state: dict) -> list:
    return next(u["scopes"] for u in state["users"] if u["username"] == "boss")


def test_role_change_roundtrip(tmp_path: Path) -> None:
    """「设置权限」= 三种角色切换：user/vip/admin。

    守卫与停用一致：改自己拒绝；把最后一个启用管理员降级拒绝；
    角色变化踢掉该账号全部会话（面板可见性立刻变化，不能等 token 过期）。
    """
    server, base = _admin(tmp_path)
    try:
        H = {"X-Admin-Token": "adm"}
        _call(base + "/api/users", method="POST", headers=H,
              body={"username": "boss", "password": "password123", "role": "admin"})
        _call(base + "/api/users", method="POST", headers=H,
              body={"username": "alice", "password": "password123"})
        # alice 登录（普通用户也能登面板）
        st, body, _ = _call(base + "/login", method="POST",
                            body={"username": "alice", "password": "password123"})
        sid = body.get("session") or ""
        # 站长把 alice 升为 vip
        alice_id = _uid(server, "alice")
        st, state, _ = _call(base + f"/api/users/{alice_id}", method="PUT",
                             headers=H, body={"role": "vip"})
        assert st == 200
        assert next(u["role"] for u in state["users"]
                    if u["username"] == "alice") == "vip"
        # 角色变了 → 旧会话被踢
        st, _, _ = _call(base + "/api/users", method="GET",
                         headers={"X-Admin-Session": sid})
        assert st == 401
        # 非法角色 → 400
        st, body, _ = _call(base + f"/api/users/{alice_id}", method="PUT",
                            headers=H, body={"role": "superman"})
        assert st == 400 and "未知角色" in body.get("error", "")
        # 把唯一管理员降级 → 400
        boss_id = _uid(server, "boss")
        st, body, _ = _call(base + f"/api/users/{boss_id}", method="PUT",
                            headers=H, body={"role": "user"})
        assert st == 400 and "至少要保留" in body.get("error", "")
    finally:
        server.shutdown()
        server.server_close()
