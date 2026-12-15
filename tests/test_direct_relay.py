# -*- coding: utf-8 -*-
"""原生 Responses 直连通道（openai-responses）。

这条路存在的唯一理由：Responses 独有的字段（input_audio / video_read /
reasoning.experimental.persistent）在 Anthropic IR 里没有容身之处，过一遍
翻译就等于丢。所以报文必须**原样**到上游，只旁路解析 usage 计费。

用例用假上游，不花上游的钱。
"""

from __future__ import annotations

import json
import threading
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relayhub.gateway.pool import (PROTOCOL_ANTHROPIC, PROTOCOL_OPENAI_RESPONSES,
                                   KeyPool, UpstreamKey)
from relayhub.gateway.router import KeyPoolRouter
from relayhub.gateway.service import RelayServer
from tests.support import gateway_for


class _ResponsesUpstream(BaseHTTPRequestHandler):
    """只吐 Responses 事件帧，并把收到的原始报文记下来。"""

    protocol_version = "HTTP/1.1"
    seen: dict = {}

    def log_message(self, *args) -> None:  # noqa: ANN002
        return

    def do_POST(self) -> None:  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).seen = {
            "path": self.path,
            "auth": self.headers.get("Authorization"),
            "body": json.loads(raw or b"{}"),
            "raw": raw,
        }
        if "text/event-stream" in (self.headers.get("Accept") or ""):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for payload in (
                {"type": "response.output_text.delta", "delta": "答案"},
                {"type": "response.completed", "response": {"usage": {
                    "input_tokens": 100, "output_tokens": 40,
                    "input_tokens_details": {"cached_tokens": 60}}}},
            ):
                text = "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"
                data = text.encode()
                self.wfile.write(f"{len(data):X}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        data = json.dumps({"id": "resp_1", "status": "completed",
                           "output_text": "答案",
                           "usage": {"input_tokens": 10, "output_tokens": 5}},
                          ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _key(protocol: str, base_url: str, **kwargs) -> UpstreamKey:
    return UpstreamKey(
        key_id=str(uuid.uuid4()), label="native", base_url=base_url,
        api_key="up_key", protocol=protocol, models=("gpt-x",),
        model_windows={"gpt-x": 1050000}, **kwargs,
    )


def _start_upstream() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ResponsesUpstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _post(base: str, payload: dict, stream: bool) -> tuple[int, str]:
    request = urllib.request.Request(
        base + "/v1/responses",
        data=json.dumps(payload, ensure_ascii=False).encode(), method="POST",
        headers={"Content-Type": "application/json",
                 "Accept": "text/event-stream" if stream else "application/json"})
    with urllib.request.urlopen(request, timeout=20) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def test_native_channel_is_excluded_from_normal_routing() -> None:
    """原生通道只接 /v1/responses，不能混进 chat/messages 的候选。"""
    native = _key(PROTOCOL_OPENAI_RESPONSES, "http://127.0.0.1:9/v1")
    plain = _key(PROTOCOL_ANTHROPIC, "http://127.0.0.1:9/v1")
    router = KeyPoolRouter(KeyPool([native, plain]))
    assert native not in router.pool.candidates("gpt-x")
    assert router.responses_native_key("gpt-x") is native
    assert router.responses_native_key("other-model") is None


def test_audio_input_survives_passthrough() -> None:
    """音频块必须原样到上游——这正是走 IR 做不到的事。"""
    up = _start_upstream()
    try:
        base_url = f"http://127.0.0.1:{up.server_address[1]}/v1"
        router = KeyPoolRouter(KeyPool([_key(PROTOCOL_OPENAI_RESPONSES, base_url)]))
        with gateway_for(router) as base:
            payload = {"model": "gpt-x", "input": [{"role": "user", "content": [
                {"type": "input_text", "text": "这段音频里是什么"},
                {"type": "input_audio", "file_id": "file-abc"}]}],
                "tools": [{"type": "video_read", "execution": "server"}],
                "reasoning": {"experimental": {"persistent": {"deadline": "24h"}}}}
            status, body = _post(base, payload, stream=False)
        assert status == 200
        seen = _ResponsesUpstream.seen
        assert seen["path"].endswith("/responses")
        # 原样：音频 / video_read / persistent 一个都不能少
        content = seen["body"]["input"][0]["content"]
        assert any(block.get("type") == "input_audio" for block in content)
        assert seen["body"]["tools"][0]["type"] == "video_read"
        assert seen["body"]["reasoning"]["experimental"]["persistent"]["deadline"] == "24h"
        assert seen["auth"] == "Bearer up_key"
        # 客户端拿到的是上游原始 JSON（不做二次编码）
        assert json.loads(body)["usage"]["input_tokens"] == 10
    finally:
        up.shutdown()
        up.server_close()


def test_stream_bytes_are_forwarded_and_usage_is_read() -> None:
    """流式：字节直通 + 从 response.completed 读用量（计费的唯一依据）。"""
    up = _start_upstream()
    try:
        base_url = f"http://127.0.0.1:{up.server_address[1]}/v1"
        key = _key(PROTOCOL_OPENAI_RESPONSES, base_url)
        router = KeyPoolRouter(KeyPool([key]))
        with gateway_for(router) as base:
            status, body = _post(base, {"model": "gpt-x", "input": "hi",
                                        "stream": True}, stream=True)
        assert status == 200
        assert "response.output_text.delta" in body
        assert "答案" in body
        assert "response.completed" in body
    finally:
        up.shutdown()
        up.server_close()


def test_billing_follows_upstream_usage(tmp_path) -> None:
    """直连渠道的扣点必须等于"按上游 usage 反算"的值。

    这条是防回归的核心：直连绕开了 IR，用量只能从 response.completed 里取；
    取错一个数，用户扣的钱就和上游成本对不上，而且**不会报错**。
    假上游固定给 input=100（其中 60 是缓存命中）/ output=40，用户标价
    站点价 1/2，但该模型单独定价 10/20（走 model_prices），缓存命中按
    该模型输入价的 1/10 折算：
      未命中 40×10/1000   = 0.40
      命中   60×1.0/1000  = 0.06
      输出   40×20/1000   = 0.80
      合计 1.26
    """
    from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
    from relayhub.gateway.users import User, UserPool, UserStore

    up = _start_upstream()
    try:
        base_url = f"http://127.0.0.1:{up.server_address[1]}/v1"
        # 渠道侧也按模型填成本：直连路径必须把这个数记进请求日志，
        # 否则这条渠道在成本报表里永远是 0（利润虚高）
        router = KeyPoolRouter(KeyPool([_key(
            PROTOCOL_OPENAI_RESPONSES, base_url,
            model_prices={"gpt-x": {"in": 8.0, "out": 40.0}})]))

        users_path = tmp_path / "users.json"
        # 站点价 1/2，但给该模型单独定价 10/20：直连路径必须用**模型价**，
        # 否则贵模型和便宜模型扣一样多（这条是防"按模型计价只改了普通路径"）
        UserPool(users=[User(user_id="u1", username="bill",
                             password_hash="x", quota=10_000)],
                 price_in_per_1k=1.0, price_out_per_1k=2.0,
                 model_prices={"gpt-x": {"in": 10.0, "out": 20.0}}).save(users_path)
        store = UserStore(users_path)
        tokens_path = tmp_path / "tokens.json"
        TokenPool([DownstreamToken(token_id="t1", name="test", token="sk-test",
                                   models=("gpt-x",), user_id="u1")]).save(tokens_path)

        log_path = tmp_path / "requests.jsonl"
        server = RelayServer(("127.0.0.1", 0), router, api_key=None,
                             event_delay=0.0, users=store,
                             tokens=TokenStore(tokens_path),
                             request_log=log_path)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = server.base_url
        try:
            request = urllib.request.Request(
                base + "/v1/responses",
                data=json.dumps({"model": "gpt-x", "input": "hi",
                                 "stream": True}).encode(), method="POST",
                headers={"Content-Type": "application/json",
                         "Accept": "text/event-stream",
                         "Authorization": "Bearer sk-test"})
            with urllib.request.urlopen(request, timeout=20) as resp:
                resp.read()
        finally:
            server.shutdown()
            server.server_close()

        fresh = store.pool.get("u1")
        spent = 10_000 - float(fresh.quota)
        assert abs(spent - 1.26) < 1e-6, f"扣了 {spent}，应为 1.26（模型价 10/20 + 缓存折扣）"

        # 请求明细按天分文件（requests-YYYY-MM-DD.jsonl），必须走 reqlog.tail
        from relayhub.gateway import reqlog

        entries = reqlog.tail(log_path, limit=5)
        entry = entries[-1] if entries else {}
        # 上游成本按渠道的模型价：100/1000*8 + 40/1000*40 = 2.4 → ceil 3
        assert entry.get("upstream_cost") == 3, entry
    finally:
        up.shutdown()
        up.server_close()
