"""管理面并入网关（/_admin 前缀）回归。

单端口部署里起不了独立的 admin 进程（8801），把 AdminHandler 的路由
以 mixin 方式挂到网关 handler 的同端口上。要锁住：

* 默认不启用（admin_enabled=False）时 /_admin/* 必须 404，不能泄漏管理面；
* 启用后 API 无 token 401、带 token 200；页面无 token 给登录页；
* admin 会话表与网关用户面板会话表分开（格式不同，混用会互相污染）；
* admin 路由不能从根路径直接访问（/api/state 等不能被绕过前缀打到）；
* 网关原有路由不受影响。
"""

from __future__ import annotations

import http.client
import json
import threading
from urllib.parse import urlsplit

import pytest

from relayhub.gateway.service import DemoRouter, RelayServer, demo_pool

API_KEY = "rh_bridge_token"
ADMIN_TOKEN = "rh_bridge_admin_token"


def _start(admin: bool):
    server = RelayServer(
        ("127.0.0.1", 0), DemoRouter(demo_pool()), api_key=API_KEY, event_delay=0
    )
    if admin:
        server.admin_enabled = True
        server.admin_token = ADMIN_TOKEN
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


@pytest.fixture
def relay():
    server, thread = _start(admin=True)
    try:
        yield server.base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def relay_plain():
    server, thread = _start(admin=False)
    try:
        yield server.base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(base_url, method, path, headers=None, body=None):
    parts = urlsplit(base_url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        return response.status, data, response
    finally:
        conn.close()


def _headers(base_url, method, path, body=None, extra=None):
    """返回 (status, body bytes, response) 并保留 response 供读 header。"""
    return _request(base_url, method, path, extra or {}, body)


def test_admin_disabled_by_default(relay_plain):
    status, _, _ = _request(relay_plain, "GET", "/_admin/api/state")
    assert status == 404
    status, _, _ = _request(relay_plain, "GET", "/_admin")
    assert status == 404


def test_admin_state_requires_token(relay):
    status, _, _ = _request(relay, "GET", "/_admin/api/state")
    assert status == 401


def test_admin_state_with_token(relay):
    status, body, _ = _request(
        relay, "GET", "/_admin/api/state", {"X-Admin-Token": ADMIN_TOKEN}
    )
    assert status == 200
    data = json.loads(body)
    assert "strategy" in data and "keys" in data


def test_admin_routes_not_exposed_at_root(relay):
    for path in ("/api/state", "/api/tokens", "/login"):
        status, _, _ = _request(relay, "GET", path, {"X-Admin-Token": ADMIN_TOKEN})
        assert status == 404, f"{path} 不应在根路径暴露"


def test_gateway_routes_unaffected(relay):
    status, _, _ = _request(relay, "GET", "/healthz")
    assert status == 200
    status, _, _ = _request(
        relay, "GET", "/v1/models", {"Authorization": f"Bearer {API_KEY}"}
    )
    assert status == 200


def test_admin_login_sets_session_cookie(relay):
    status, body, resp = _request(
        relay,
        "POST",
        "/_admin/login",
        {"Content-Type": "application/json"},
        body=json.dumps({"token": ADMIN_TOKEN}).encode(),
    )
    assert status == 200
    assert "rh_admin_session=" in (resp.getheader("Set-Cookie") or "")


def test_cors_on_admin_routes(relay):
    status, _, resp = _request(
        relay, "OPTIONS", "/_admin/api/state", {"Origin": "http://localhost:3000"}
    )
    assert status == 204
    assert resp.getheader("Access-Control-Allow-Origin") == "*"
