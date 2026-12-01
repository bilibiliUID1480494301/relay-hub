# -*- coding: utf-8 -*-
"""公网安全闸与演示池向量端点。

两条都是实测发现的：
1. `--public` 没有任何凭证时曾经能起来——因为 `--api-key` 有个写死的默认值，
   安全检查把"默认值非空"当成了"用户配了凭证"；
2. 演示池缺 `relay_embeddings`，`/v1/embeddings` 直接 500。
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from relayhub.gateway.__main__ import DEFAULT_LOCAL_KEY, _public_safety_error


def test_default_key_does_not_count_as_configured() -> None:
    """默认串写在文档里、每个安装都有，它不构成公网凭证。"""
    assert _public_safety_error(DEFAULT_LOCAL_KEY, 0) is not None
    assert _public_safety_error("", 0) is not None
    assert _public_safety_error(None, 0) is not None


def test_real_key_or_token_passes() -> None:
    assert _public_safety_error("sk-user-real-key", 0) is None
    assert _public_safety_error(None, 1) is None
    assert _public_safety_error(DEFAULT_LOCAL_KEY, 1) is None   # 有令牌就够


def test_demo_router_serves_embeddings() -> None:
    from relayhub.gateway.service import RelayServer, demo_router

    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key="k", event_delay=0.0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        body = json.dumps({"model": "glm-5.2", "input": ["你好", "hello"]}).encode()
        request = urllib.request.Request(server.base_url + "/v1/embeddings",
                                         data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("x-api-key", "k")
        with urllib.request.urlopen(request, timeout=15) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode())
        assert data["object"] == "list"
        assert len(data["data"]) == 2
        assert len(data["data"][0]["embedding"]) == 8
        assert data["usage"]["total_tokens"] > 0
    finally:
        server.shutdown()
        server.server_close()


def test_demo_embeddings_handles_single_string() -> None:
    from relayhub.gateway.service import demo_router

    payload, label, tokens = demo_router().relay_embeddings("m", {"input": "single"})
    assert len(payload["data"]) == 1 and label == "demo" and tokens >= 1
