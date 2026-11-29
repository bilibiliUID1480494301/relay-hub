# -*- coding: utf-8 -*-
"""工具（function calling）跨方言转发。

关注的不是"能不能调"，而是三个静默失效点：

1. `tool_choice` 在翻译时被丢掉 → 客户端要求"必须调工具"，模型却回文本；
2. `tool_use` / `tool_calls` 的 id 对不上 → 回传工具结果时上游拒绝；
3. 流式下多个工具并行调用，块索引错位 → 客户端拿到半截 JSON。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from relayhub.gateway.upstream import (
    to_anthropic_request,
    to_openai_request,
    to_anthropic_message,
)

TOOLS_OPENAI = [{
    "type": "function",
    "function": {
        "name": "get_weather",
        "description": "查天气",
        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
    },
}]
TOOLS_ANTHROPIC = [{
    "name": "get_weather",
    "description": "查天气",
    "input_schema": {"type": "object", "properties": {"city": {"type": "string"}}},
}]


def test_tool_choice_maps_both_ways() -> None:
    # OpenAI → Anthropic
    assert to_anthropic_request({"model": "m", "messages": [], "tools": TOOLS_OPENAI,
                                 "tool_choice": "required"})["tool_choice"] == {"type": "any"}
    assert to_anthropic_request({"model": "m", "messages": [], "tools": TOOLS_OPENAI,
                                 "tool_choice": "none"})["tool_choice"] == {"type": "none"}
    named = to_anthropic_request({
        "model": "m", "messages": [], "tools": TOOLS_OPENAI,
        "tool_choice": {"type": "function", "function": {"name": "get_weather"}},
    })
    assert named["tool_choice"] == {"type": "tool", "name": "get_weather"}

    # Anthropic → OpenAI
    assert to_openai_request({"model": "m", "messages": [], "tools": TOOLS_ANTHROPIC,
                              "tool_choice": {"type": "any"}})["tool_choice"] == "required"
    assert to_openai_request({"model": "m", "messages": [], "tools": TOOLS_ANTHROPIC,
                              "tool_choice": {"type": "tool", "name": "get_weather"}})[
        "tool_choice"] == {"type": "function", "function": {"name": "get_weather"}}


def test_tool_choice_dropped_without_tools() -> None:
    """没有 tools 时不该发 tool_choice——部分上游会因此直接 400。"""
    out = to_anthropic_request({"model": "m", "messages": [], "tool_choice": "required"})
    assert "tool_choice" not in out


def test_tool_use_and_tool_result_roundtrip() -> None:
    """Anthropic 的 tool_use/tool_result ⇄ OpenAI 的 tool_calls/tool 消息。"""
    anthropic = {
        "model": "m",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": "北京天气"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "我查一下"},
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
                 "input": {"city": "北京"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1",
                 "content": [{"type": "text", "text": "晴 25℃"}]},
            ]},
        ],
        "tools": TOOLS_ANTHROPIC,
    }
    oai = to_openai_request(anthropic)
    assistant = [m for m in oai["messages"] if m["role"] == "assistant"][0]
    assert assistant["tool_calls"][0]["id"] == "toolu_1"
    assert assistant["tool_calls"][0]["function"]["name"] == "get_weather"
    tool_msg = [m for m in oai["messages"] if m["role"] == "tool"][0]
    assert tool_msg["tool_call_id"] == "toolu_1"
    assert "25" in json.dumps(tool_msg["content"], ensure_ascii=False)


def test_openai_tool_calls_become_tool_use_blocks() -> None:
    """上游回 tool_calls → 网关回 Anthropic 的 tool_use 块（非流式）。"""
    message, _tin, _tout = to_anthropic_message({
        "id": "chatcmpl-1",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": None,
            "tool_calls": [{"id": "call_1", "type": "function",
                            "function": {"name": "get_weather",
                                         "arguments": '{"city":"上海"}'}}],
        }}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }, "m")
    blocks = [b for b in message["content"] if b["type"] == "tool_use"]
    assert blocks and blocks[0]["id"] == "call_1"
    assert blocks[0]["input"] == {"city": "上海"}
    assert message["stop_reason"] == "tool_use"


# ---------------------------------------------------------------- 端到端


class _ToolUpstream(BaseHTTPRequestHandler):
    """只会回一个 tool_call 的上游（OpenAI 方言）。"""

    protocol_version = "HTTP/1.1"
    calls: list[dict[str, Any]] = []

    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.calls.append(json.loads(self.rfile.read(length) or b"{}"))
        body = json.dumps({
            "id": "chatcmpl-tool", "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": None,
                "tool_calls": [{"id": "call_9", "type": "function",
                                "function": {"name": "get_weather",
                                             "arguments": '{"city":"广州"}'}}],
            }}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 8},
        }, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def tool_upstream() -> Any:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ToolUpstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_tool_choice_reaches_the_upstream(tool_upstream: str) -> None:
    """强制工具调用的意图必须真的送到上游，而不是在中转时蒸发。"""
    from relayhub.gateway.pool import PROTOCOL_OPENAI_CHAT, KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter
    from tests.support import gateway_for

    _ToolUpstream.calls.clear()
    key = UpstreamKey(key_id="t", label="tool", base_url=tool_upstream, api_key="k",
                      protocol=PROTOCOL_OPENAI_CHAT, models=("glm-5.2",),
                      model_windows={"glm-5.2": 10 ** 7})
    with gateway_for(KeyPoolRouter(KeyPool([key])), "k") as base:
        import urllib.request
        body = json.dumps({
            "model": "glm-5.2", "max_tokens": 32, "temperature": 0,
            "tools": TOOLS_ANTHROPIC,
            "tool_choice": {"type": "any"},
            "messages": [{"role": "user", "content": "广州天气"}],
        }).encode()
        request = urllib.request.Request(f"{base}/v1/messages", data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("x-api-key", "k")
        with urllib.request.urlopen(request, timeout=15) as resp:
            message = json.loads(resp.read().decode())

    # 1) tool_choice 到了上游（Anthropic 的 any → OpenAI 的 required）
    assert _ToolUpstream.calls, "上游没被调用"
    assert _ToolUpstream.calls[0].get("tool_choice") == "required"
    # 2) 工具定义也到了上游
    assert _ToolUpstream.calls[0]["tools"][0]["function"]["name"] == "get_weather"
    # 3) 回给客户端的是 Anthropic 形态的 tool_use
    blocks = [b for b in message["content"] if b["type"] == "tool_use"]
    assert blocks and blocks[0]["input"] == {"city": "广州"}
    assert message["stop_reason"] == "tool_use"


# ---------------------------------------------------------------- 思维链


def test_reasoning_content_roundtrip() -> None:
    """DeepSeek 思考模式 + tools 要求历史轮次回传思维链，否则 400。
    网关必须把它在 thinking 块与 reasoning_content 之间来回搬运。"""
    # OpenAI 请求 → Anthropic 请求：assistant 的 reasoning_content 变成 thinking 块
    ant = to_anthropic_request({
        "model": "m",
        "messages": [{"role": "assistant", "content": "答案", "reasoning_content": "先想这一步"}],
    })
    blocks = ant["messages"][0]["content"]
    assert blocks[0] == {"type": "thinking", "thinking": "先想这一步"}
    assert blocks[1]["type"] == "text"

    # Anthropic 请求 → OpenAI 请求：thinking 块变回 reasoning_content
    oai = to_openai_request({
        "model": "m",
        "messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "先想这一步"},
            {"type": "text", "text": "答案"},
        ]}],
    })
    assert oai["messages"][0]["reasoning_content"] == "先想这一步"
    assert oai["messages"][0]["content"] == "答案"


def test_reasoning_content_becomes_thinking_block_in_response() -> None:
    message, _tin, _tout = to_anthropic_message({
        "choices": [{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": "答案", "reasoning_content": "想了三步",
        }}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 4},
    }, "m")
    assert message["content"][0] == {"type": "thinking", "thinking": "想了三步"}
    assert message["content"][1]["type"] == "text"


class _ThinkStream(BaseHTTPRequestHandler):
    """先吐思维链、再吐正文的上游（OpenAI 方言 SSE）。"""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunks = [
            {"choices": [{"delta": {"reasoning_content": "先想"}}]},
            {"choices": [{"delta": {"reasoning_content": "再想"}}]},
            {"choices": [{"delta": {"content": "答案"}}]},
        ]
        for chunk in chunks:
            payload = ("data: " + json.dumps(chunk, ensure_ascii=False) + chr(10) + chr(10)).encode()
            self.wfile.write((format(len(payload), "X") + chr(13) + chr(10)).encode() + payload + (chr(13) + chr(10)).encode())
            self.wfile.flush()
        done = ("data: [DONE]" + chr(10) + chr(10)).encode()
        self.wfile.write((format(len(done), "X") + chr(13) + chr(10)).encode() + done + (chr(13) + chr(10)).encode())
        self.wfile.write(("0" + chr(13) + chr(10) + chr(13) + chr(10)).encode())

def test_streaming_thinking_precedes_text() -> None:
    from relayhub.gateway.pool import PROTOCOL_OPENAI_CHAT, UpstreamKey
    from relayhub.gateway.upstream import stream_events

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ThinkStream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        key = UpstreamKey(key_id="k", label="think", base_url=f"http://127.0.0.1:{server.server_address[1]}",
                          api_key="k", protocol=PROTOCOL_OPENAI_CHAT, models=("m",))
        events = list(stream_events(key, {"model": "m", "messages": [], "stream": True}))
    finally:
        server.shutdown()
        server.server_close()

    kinds = [(name, payload.get("index")) for name, payload in events]
    # thinking 块在 index 0，正文在 index 1，且 thinking 先出现
    assert ("content_block_start", 0) in kinds
    first_think = next(i for i, (n, p) in enumerate(events)
                       if n == "content_block_delta" and p["delta"]["type"] == "thinking_delta")
    first_text = next(i for i, (n, p) in enumerate(events)
                      if n == "content_block_delta" and p["delta"]["type"] == "text_delta")
    assert first_think < first_text
    assert events[first_text][1]["index"] == 1


def test_base64_document_reaches_upstream(tool_upstream: str) -> None:
    """OCR 的常见形态：把 PDF base64 塞进 image_url 走 chat。

    网关不该改写这类请求——base64 被重编码会破坏 MIME 前缀与内容。
    """
    from relayhub.gateway.pool import PROTOCOL_OPENAI_CHAT, KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter
    from tests.support import gateway_for

    _ToolUpstream.calls.clear()
    key = UpstreamKey(key_id="t2", label="ocr-chat", base_url=tool_upstream, api_key="k",
                      protocol=PROTOCOL_OPENAI_CHAT, models=("deepseek-ocr",),
                      model_windows={"deepseek-ocr": 10 ** 7})
    data_uri = "data:application/pdf;base64,JVBERi0xLjQK"
    with gateway_for(KeyPoolRouter(KeyPool([key])), "k") as base:
        import urllib.request
        body = json.dumps({
            "model": "deepseek-ocr", "max_tokens": 64,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": data_uri}},
            ]}],
        }).encode()
        request = urllib.request.Request(f"{base}/v1/chat/completions", data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("x-api-key", "k")
        try:
            urllib.request.urlopen(request, timeout=15).read()
        except Exception:  # noqa: BLE001 - 假上游回的是 chat 结构，够验证转发即可
            pass

    assert _ToolUpstream.calls, "上游没被调用"
    sent = json.dumps(_ToolUpstream.calls[0], ensure_ascii=False)
    assert data_uri in sent, "base64 文档在转发时被改写或丢弃"
    assert _ToolUpstream.calls[0]["model"] == "deepseek-ocr"
