"""CORS 预检回归。

历史 bug：stdlib `BaseHTTPRequestHandler` 没实现 `do_OPTIONS`，对预检请求回
`501 Unsupported method`。带 WebView/浏览器内核的第三方客户端（chat-cc 这类
Web APP）跨域调用时，POST 之前必先发 OPTIONS——拿到 501 就直接报「HTTP 501」，
正式请求根本没发出去；而 curl 直接 POST 一直是 200，所以这个坑很容易漏。

这里锁两件事：预检必须 204 且带齐 CORS 头；正常响应也必须带（浏览器只认
实际响应上的 `Access-Control-Allow-Origin`）。
"""

from __future__ import annotations

import http.client
import threading
from urllib.parse import urlsplit

import pytest

from relayhub.gateway.service import DemoRouter, RelayServer, demo_pool

API_KEY = "rh_test_token"


@pytest.fixture
def relay() -> str:
    """起一个参考中转站，返回 base_url。"""
    server = RelayServer(
        ("127.0.0.1", 0), DemoRouter(demo_pool()), api_key=API_KEY, event_delay=0
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(base_url: str, method: str, path: str, headers: dict[str, str]):
    parts = urlsplit(base_url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        response.read()
        return response
    finally:
        conn.close()


def test_options_preflight_returns_204_with_cors_headers(relay: str) -> None:
    response = _request(
        relay,
        "OPTIONS",
        "/v1/chat/completions",
        {
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )

    assert response.status == 204
    assert response.getheader("Access-Control-Allow-Origin") == "*"
    allow_headers = (response.getheader("Access-Control-Allow-Headers") or "").lower()
    assert "authorization" in allow_headers
    assert "content-type" in allow_headers
    assert "POST" in (response.getheader("Access-Control-Allow-Methods") or "")


def test_normal_response_carries_cors_headers(relay: str) -> None:
    response = _request(
        relay,
        "GET",
        "/v1/models",
        {"Authorization": f"Bearer {API_KEY}", "Origin": "http://localhost:3000"},
    )

    assert response.status == 200
    assert response.getheader("Access-Control-Allow-Origin") == "*"


def test_error_response_carries_cors_headers(relay: str) -> None:
    """401 也要带 CORS 头，否则浏览器把错误读成网络错误，用户看不到原因。"""
    response = _request(
        relay,
        "GET",
        "/v1/models",
        {"Authorization": "Bearer wrong-key", "Origin": "http://localhost:3000"},
    )

    assert response.status == 401
    assert response.getheader("Access-Control-Allow-Origin") == "*"
