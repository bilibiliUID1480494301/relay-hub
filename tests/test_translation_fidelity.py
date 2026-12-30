# -*- coding: utf-8 -*-
"""OpenAI ⇄ Anthropic 翻译保真度：请求参数 / 内容块 / 推理档位 / usage 口径 / 计费。

覆盖两类真实痛点：
  * 之前 OpenAI 客户端的 max_completion_tokens / parallel_tool_calls / developer /
    file / user / top_k / reasoning_effort 在翻译中被静默丢弃（reasoning_effort 甚至
    会被原样发给 Anthropic 上游导致 500）；
  * Anthropic 原生 usage 的 input_tokens 不含缓存读，直接透传给 OpenAI 客户端会
    少算 prompt_tokens、丢掉 cached_tokens，计费也会把缓存读算错。
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from relayhub.gateway import service as svc
from relayhub.gateway import upstream
from relayhub.gateway.pool import PROTOCOL_ANTHROPIC, PROTOCOL_OPENAI_CHAT, KeyPool, UpstreamKey
from relayhub.gateway.router import KeyPoolRouter
from relayhub.gateway.service import RelayServer
from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
from relayhub.gateway.users import User, UserPool, UserStore, hash_password
from tests.support import FakeUpstream, make_key


# ---------------------------------------------------------------- 请求翻译：OpenAI → IR


def test_openai_request_params_survive_translation() -> None:
    out = upstream.to_anthropic_request({
        "model": "m",
        "max_completion_tokens": 2048,
        "parallel_tool_calls": False,
        "user": "u-123",
        "top_k": 40,
        "reasoning_effort": "high",
        "tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}],
        "messages": [
            {"role": "developer", "content": "系统指令"},
            {"role": "user", "content": "hi"},
        ],
    })
    assert out["max_tokens"] == 2048
    assert out["system"] == "系统指令"
    assert out["metadata"] == {"user_id": "u-123"}
    assert out["top_k"] == 40
    assert out["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}
    # high(16384) 受 max_tokens 限制：给正文留 1024 → 1024
    assert out["thinking"] == {"type": "enabled", "budget_tokens": 1024}
    assert out["reasoning_effort"] == "high"


def test_reasoning_effort_budget_mapping_and_off() -> None:
    big = upstream.to_anthropic_request({
        "model": "m", "max_tokens": 32768, "reasoning_effort": "medium",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert big["thinking"]["budget_tokens"] == 8192
    off = upstream.to_anthropic_request({
        "model": "m", "max_tokens": 4096, "reasoning_effort": "off",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "thinking" not in off
    # max_tokens 太小放不下 1024 预算时宁可不开启，也不发非法 budget
    tiny = upstream.to_anthropic_request({
        "model": "m", "max_tokens": 1024, "reasoning_effort": "high",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "thinking" not in tiny


def test_tool_results_merge_and_legacy_function_call() -> None:
    out = upstream.to_anthropic_request({
        "model": "m",
        "messages": [
            {"role": "user", "content": "查两个城市"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "w", "arguments": "{}"}},
                {"id": "c2", "type": "function", "function": {"name": "w", "arguments": "{}"}},
            ]},
            {"role": "tool", "tool_call_id": "c1", "content": "晴"},
            {"role": "tool", "tool_call_id": "c2", "content": "雨"},
            {"role": "assistant", "content": "", "function_call": {"name": "w", "arguments": '{"city":"沪"}'}},
        ],
    })
    roles = [m["role"] for m in out["messages"]]
    assert roles == ["user", "assistant", "user", "assistant"]
    # 两条 tool 结果并进同一条 user 消息（Anthropic 要求）
    merged = out["messages"][2]["content"]
    assert [b["tool_use_id"] for b in merged] == ["c1", "c2"]
    legacy = out["messages"][3]["content"]
    assert legacy[0]["type"] == "tool_use" and legacy[0]["name"] == "w"
    assert legacy[0]["input"] == {"city": "沪"}


def test_openai_file_parts_become_anthropic_documents() -> None:
    out = upstream.to_anthropic_request({
        "model": "m",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "总结附件"},
            {"type": "file", "file": {"filename": "a.pdf",
                                      "file_data": "data:application/pdf;base64,aGk="}},
            {"type": "file", "file": {"filename": "b.txt",
                                      "file_data": "data:text/plain;base64,aGVsbG8="}},
        ]}],
    })
    blocks = out["messages"][0]["content"]
    assert blocks[1] == {"type": "document",
                         "source": {"type": "base64", "media_type": "application/pdf", "data": "aGk="}}
    assert blocks[2] == {"type": "document",
                         "source": {"type": "text", "media_type": "text/plain", "data": "hello"}}
    # file_id 没有 Anthropic 对应概念：明确 400，不静默丢
    with pytest.raises(upstream.UpstreamError) as err:
        upstream.to_anthropic_request({
            "model": "m",
            "messages": [{"role": "user", "content": [
                {"type": "file", "file": {"file_id": "file-abc"}},
            ]}],
        })
    assert err.value.status == 400


# ---------------------------------------------------------------- 请求翻译：IR → OpenAI


def test_ir_to_openai_keeps_metadata_parallel_and_pdf() -> None:
    ir = {
        "model": "m",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "读 PDF"},
            {"type": "document", "source": {"type": "base64",
                                            "media_type": "application/pdf", "data": "aGk="}},
        ]}],
        "tools": [{"name": "f", "input_schema": {"type": "object"}}],
        "tool_choice": {"type": "auto", "disable_parallel_tool_use": True},
        "metadata": {"user_id": "u-9"},
    }
    out = upstream.to_openai_request(ir)
    assert out["user"] == "u-9"
    assert out["parallel_tool_calls"] is False
    blocks = out["messages"][0]["content"]
    assert blocks[1]["type"] == "file"
    assert blocks[1]["file"]["file_data"] == "data:application/pdf;base64,aGk="


def test_anthropic_outbound_strips_reasoning_effort() -> None:
    payload = {"model": "m", "reasoning_effort": "high",
               "thinking": {"type": "enabled", "budget_tokens": 8192}, "messages": []}
    out = upstream._anthropic_outbound(payload)
    assert "reasoning_effort" not in out
    assert out["thinking"]["budget_tokens"] == 8192
    assert "reasoning_effort" in payload  # 不改调用方原对象


# ---------------------------------------------------------------- 响应翻译：usage / finish


def _anthropic_message(usage: dict) -> dict:
    return {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
        "content": [
            {"type": "thinking", "thinking": "先想"},
            {"type": "text", "text": "答案"},
            {"type": "tool_use", "id": "tu_1", "name": "f", "input": {"x": 1}},
        ],
        "stop_reason": "refusal", "stop_sequence": None, "usage": usage,
    }


def test_openai_completion_usage_and_finish_reason() -> None:
    out = svc.openai_completion("m", _anthropic_message({
        "input_tokens": 10, "output_tokens": 5,
        "cache_read_input_tokens": 100, "cache_creation_input_tokens": 20,
    }))
    assert out["usage"] == {
        "prompt_tokens": 130, "completion_tokens": 5, "total_tokens": 135,
        "prompt_tokens_details": {"cached_tokens": 100},
    }
    assert out["choices"][0]["finish_reason"] == "content_filter"
    msg = out["choices"][0]["message"]
    assert msg["reasoning_content"] == "先想"
    assert msg["tool_calls"][0]["function"]["name"] == "f"


def _events(usage_start: dict, usage_delta: dict | None = None) -> list:
    return [
        ("message_start", {"message": {"usage": usage_start}}),
        ("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "好"}}),
        ("content_block_stop", {"index": 0}),
        ("message_delta", {"delta": {"stop_reason": "model_context_window_exceeded"},
                           "usage": usage_delta or {"output_tokens": 3}}),
        ("message_stop", {}),
    ]


def test_openai_chunks_usage_and_finish_reason() -> None:
    chunks = list(svc.openai_chunks("m", iter(_events(
        {"input_tokens": 10, "output_tokens": 0,
         "cache_read_input_tokens": 100, "cache_creation_input_tokens": 20}
    ))))
    assert chunks[-2]["choices"][0]["finish_reason"] == "length"
    usage = chunks[-1]["usage"]
    assert usage["prompt_tokens"] == 130
    assert usage["prompt_tokens_details"]["cached_tokens"] == 100
    assert usage["total_tokens"] == 133


def test_responses_completion_and_chunks_keep_tools_and_reasoning() -> None:
    message = _anthropic_message({"input_tokens": 10, "output_tokens": 5,
                                  "cache_read_input_tokens": 100})
    obj = svc.responses_completion("m", message)
    kinds = [item["type"] for item in obj["output"]]
    assert kinds == ["reasoning", "message", "function_call"]
    assert obj["output"][2]["call_id"] == "tu_1"
    assert json.loads(obj["output"][2]["arguments"]) == {"x": 1}
    assert obj["usage"]["input_tokens"] == 110
    assert obj["usage"]["input_tokens_details"]["cached_tokens"] == 100

    events = [
        ("message_start", {"message": {"usage": {
            "input_tokens": 10, "output_tokens": 0, "cache_read_input_tokens": 100}}}),
        ("content_block_start", {"index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
        ("content_block_delta", {"index": 0, "delta": {"type": "thinking_delta", "thinking": "想"}}),
        ("content_block_stop", {"index": 0}),
        ("content_block_start", {"index": 1, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"index": 1, "delta": {"type": "text_delta", "text": "答"}}),
        ("content_block_stop", {"index": 1}),
        ("content_block_start", {"index": 2, "content_block": {
            "type": "tool_use", "id": "tu_1", "name": "f", "input": {}}}),
        ("content_block_delta", {"index": 2, "delta": {"type": "input_json_delta",
                                                       "partial_json": '{"x":1}'}}),
        ("content_block_stop", {"index": 2}),
        ("message_delta", {"delta": {"stop_reason": "tool_use"},
                           "usage": {"output_tokens": 5}}),
        ("message_stop", {}),
    ]
    pairs = list(svc.responses_chunks("m", iter(events)))
    names = [name for name, _ in pairs]
    assert names[0] == "response.created" and names[-1] == "response.completed"
    assert "response.function_call_arguments.delta" in names
    assert "response.reasoning_summary_text.delta" in names
    done = pairs[-1][1]["response"]
    assert [item["type"] for item in done["output"]] == ["reasoning", "message", "function_call"]
    assert done["output_text"] == "答"
    assert done["usage"]["input_tokens"] == 110
    assert done["usage"]["input_tokens_details"]["cached_tokens"] == 100


def test_responses_to_chat_keeps_function_call_history() -> None:
    chat = svc.responses_to_chat({"model": "m", "input": [
        {"type": "message", "role": "user", "content": "查天气"},
        {"type": "function_call", "call_id": "c1", "name": "weather",
         "arguments": '{"city":"北京"}'},
        {"type": "function_call_output", "call_id": "c1", "output": "晴"},
    ]})
    assert [m["role"] for m in chat["messages"]] == ["user", "assistant", "tool"]
    assert chat["messages"][1]["tool_calls"][0]["function"]["name"] == "weather"
    assert chat["messages"][2]["tool_call_id"] == "c1"


# ---------------------------------------------------------------- 集成：上游回包 usage / 计费


class _UsageUpstream(BaseHTTPRequestHandler):
    """按请求协议回固定 usage（含缓存读）的上游。"""

    protocol_version = "HTTP/1.1"
    requests: list[dict] = []

    def log_message(self, *args: object) -> None:
        return

    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _sse(self, chunks: list[str]) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for text in chunks:
            data = text.encode("utf-8")
            self.wfile.write(f"{len(data):X}\r\n".encode() + data + b"\r\n")
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_POST(self) -> None:  # noqa: N802
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw.decode("utf-8") or "{}")
        type(self).requests.append({"path": self.path, "body": body,
                                    "headers": {k.lower(): v for k, v in self.headers.items()}})
        anthropic = self.path.split("?")[0].endswith("/messages")
        streaming = bool(body.get("stream"))
        if anthropic:
            if streaming:
                self._sse([
                    "event: message_start\ndata: " + json.dumps({
                        "type": "message_start",
                        "message": {"id": "msg_u", "type": "message", "role": "assistant",
                                    "model": body.get("model"), "content": [],
                                    "stop_reason": None,
                                    "usage": {"input_tokens": 4, "output_tokens": 0,
                                              "cache_read_input_tokens": 3000,
                                              "cache_creation_input_tokens": 0}},
                    }) + "\n\n",
                    "event: content_block_start\ndata: " + json.dumps({
                        "type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}) + "\n\n",
                    "event: content_block_delta\ndata: " + json.dumps({
                        "type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "ok"}}) + "\n\n",
                    "event: content_block_stop\ndata: " + json.dumps({
                        "type": "content_block_stop", "index": 0}) + "\n\n",
                    "event: message_delta\ndata: " + json.dumps({
                        "type": "message_delta",
                        "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                        "usage": {"output_tokens": 2}}) + "\n\n",
                    "event: message_stop\ndata: " + json.dumps({"type": "message_stop"}) + "\n\n",
                ])
                return
            self._json(200, {
                "id": "msg_u", "type": "message", "role": "assistant",
                "model": body.get("model"),
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn", "stop_sequence": None,
                "usage": {"input_tokens": 4, "output_tokens": 2,
                          "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 0},
            })
            return
        if streaming:
            self._sse([
                "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": "ok"},
                                                    "finish_reason": None}]}) + "\n\n",
                "data: " + json.dumps({"choices": [{"index": 0, "delta": {},
                                                    "finish_reason": "stop"}],
                                       "usage": {"prompt_tokens": 3004, "completion_tokens": 2,
                                                 "total_tokens": 3006,
                                                 "prompt_tokens_details": {"cached_tokens": 3000}}}) + "\n\n",
                "data: [DONE]\n\n",
            ])
            return
        self._json(200, {
            "id": "chatcmpl-u", "object": "chat.completion", "created": int(time.time()),
            "model": body.get("model"),
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": 3004, "completion_tokens": 2, "total_tokens": 3006,
                      "prompt_tokens_details": {"cached_tokens": 3000}},
        })


def _start_usage_upstream():
    _UsageUpstream.requests = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UsageUpstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _post(url: str, path: str, body: dict, headers: dict) -> tuple[int, str]:
    req = urllib.request.Request(url + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in headers.items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def _billing_server(tmp_path, protocol: str, base_url: str):
    key = UpstreamKey(
        key_id="k-up", label="up", base_url=base_url, api_key="up_key",
        protocol=protocol, models=("glm-5.2",), model_windows={"glm-5.2": 1000000},
    )
    users_path = tmp_path / "users.json"
    UserPool(
        [User(user_id="u1", username="u1", password_hash=hash_password("password8"),
              quota=100.0, group="default")],
        groups={"default": 1.0},
        model_prices={"glm-5.2": {"in": 0.004, "out": 0.02, "cache_in": 0.0002}},
    ).save(users_path)
    tokens_path = tmp_path / "tokens.json"
    TokenPool([DownstreamToken(token_id="t1", name="tk", token="rh_tk", user_id="u1")]).save(tokens_path)
    server = RelayServer(
        ("127.0.0.1", 0), KeyPoolRouter(KeyPool([key])), api_key=None,
        event_delay=0.0, users=UserStore(users_path), tokens=TokenStore(tokens_path),
        request_log=tmp_path / "req.jsonl",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, users_path


EXPECTED_COST = (4 * 0.004 + 3000 * 0.0002 + 2 * 0.02) / 1000  # 0.000656 元


@pytest.mark.parametrize("streaming", [False, True])
def test_anthropic_upstream_cache_usage_bills_and_reports_correctly(tmp_path, streaming) -> None:
    up = _start_usage_upstream()
    try:
        base_url = f"http://127.0.0.1:{up.server_address[1]}/v1"
        server, thread, users_path = _billing_server(tmp_path, PROTOCOL_ANTHROPIC, base_url)
        try:
            body = {"model": "glm-5.2", "stream": streaming,
                    "messages": [{"role": "user", "content": "hi"}]}
            status, raw = _post(server.base_url, "/v1/chat/completions", body,
                                {"Authorization": "Bearer rh_tk"})
            assert status == 200
            if streaming:
                usage = None
                for line in raw.splitlines():
                    if not line.startswith("data: ") or line == "data: [DONE]":
                        continue
                    chunk = json.loads(line[len("data: "):])
                    if chunk.get("usage"):
                        usage = chunk["usage"]
                assert usage is not None
                assert usage["prompt_tokens"] == 3004
                assert usage["prompt_tokens_details"]["cached_tokens"] == 3000
            else:
                out = json.loads(raw)
                assert out["usage"]["prompt_tokens"] == 3004
                assert out["usage"]["prompt_tokens_details"]["cached_tokens"] == 3000
            # 流式记账在流尾字节之后落盘，轮询等它写完
            spent = 0.0
            for _ in range(100):
                stored = UserPool.load(users_path)
                spent = 100.0 - stored.get("u1").quota
                if spent > 0:
                    break
                time.sleep(0.02)
            assert spent == pytest.approx(EXPECTED_COST, rel=1e-3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    finally:
        up.shutdown()
        up.server_close()


def test_openai_upstream_nonstream_cache_bills_correctly(tmp_path) -> None:
    """OpenAI 兼容上游非流式带 cached_tokens：之前 cache 字段在 IR 里丢失 → 全按输入价多收。"""
    up = _start_usage_upstream()
    try:
        base_url = f"http://127.0.0.1:{up.server_address[1]}/v1"
        server, thread, users_path = _billing_server(tmp_path, PROTOCOL_OPENAI_CHAT, base_url)
        try:
            status, raw = _post(
                server.base_url, "/v1/chat/completions",
                {"model": "glm-5.2", "messages": [{"role": "user", "content": "hi"}]},
                {"Authorization": "Bearer rh_tk"},
            )
            assert status == 200
            out = json.loads(raw)
            assert out["usage"]["prompt_tokens"] == 3004
            assert out["usage"]["prompt_tokens_details"]["cached_tokens"] == 3000
            stored = UserPool.load(users_path)
            spent = 100.0 - stored.get("u1").quota
            assert spent == pytest.approx(EXPECTED_COST, rel=1e-3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    finally:
        up.shutdown()
        up.server_close()


def test_reasoning_effort_reaches_anthropic_upstream_as_thinking() -> None:
    """OpenAI 客户端带 reasoning_effort 调 Anthropic 上游：出站翻成 thinking，不发原文。"""
    with FakeUpstream(protocol=PROTOCOL_ANTHROPIC) as up:
        router = KeyPoolRouter(KeyPool([make_key("up", up.base_url, protocol=PROTOCOL_ANTHROPIC)]))
        server = RelayServer(("127.0.0.1", 0), router, api_key="rh_m", event_delay=0.0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, _raw = _post(
                server.base_url, "/v1/chat/completions",
                {"model": "glm-5.2", "max_tokens": 4096, "reasoning_effort": "high",
                 "messages": [{"role": "user", "content": "hi"}]},
                {"Authorization": "Bearer rh_m"},
            )
            assert status == 200
            sent = up.requests[-1]["body"]
            assert "reasoning_effort" not in sent
            assert sent["thinking"] == {"type": "enabled", "budget_tokens": 3072}
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


# ---------------------------------------------------------------- Claude adaptive thinking 与缓存断点


def test_claude_adaptive_thinking_and_cache_breakpoints() -> None:
    out = upstream.to_anthropic_request({
        "model": "claude-opus-5-6",
        "max_tokens": 32000,
        "reasoning_effort": "high",
        "tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}],
        "messages": [
            {"role": "system", "content": "系统提示"},
            {"role": "user", "content": "hi"},
        ],
    })
    # 新世代 Claude：adaptive + output_config.effort，不再发已弃用/会被拒的 enabled+budget
    assert out["thinking"] == {"type": "adaptive"}
    assert out["output_config"] == {"effort": "high"}
    # 缓存断点：system 末尾、最后一个自定义工具、最后一条消息末尾，共 3 个（<=4）
    assert out["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert out["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert out["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert upstream._count_cache_control(out) == 3


def test_claude_legacy_models_keep_budget_thinking() -> None:
    out = upstream.to_anthropic_request({
        "model": "claude-opus-4-5",
        "max_tokens": 32768,
        "reasoning_effort": "medium",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert out["thinking"] == {"type": "enabled", "budget_tokens": 8192}
    assert "output_config" not in out
    # 老模型同样补缓存断点（无 system/tools 时补最后一条消息）
    assert out["messages"][-1]["content"][0]["cache_control"] == {"type": "ephemeral"}


def test_claude_adaptive_thinking_off_and_effort_mapping() -> None:
    off = upstream.to_anthropic_request({
        "model": "claude-sonnet-5-6", "max_tokens": 8192, "reasoning_effort": "off",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert "thinking" not in off and "output_config" not in off
    minimal = upstream.to_anthropic_request({
        "model": "claude-sonnet-5-6", "reasoning_effort": "minimal",
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert minimal["thinking"] == {"type": "adaptive"}
    assert minimal["output_config"] == {"effort": "low"}


def test_non_claude_model_translation_has_no_cache_control() -> None:
    out = upstream.to_anthropic_request({
        "model": "glm-5.2", "reasoning_effort": "high",
        "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "hi"}],
    })
    assert isinstance(out["system"], str)
    assert upstream._count_cache_control(out) == 0
    assert out["thinking"]["type"] == "enabled"


def test_openai_passthrough_explicit_adaptive_thinking() -> None:
    out = upstream.to_anthropic_request({
        "model": "claude-opus-5-6",
        "thinking": {"type": "adaptive", "display": "summarized"},
        "output_config": {"effort": "xhigh"},
        "messages": [{"role": "user", "content": "hi"}],
    })
    assert out["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert out["output_config"] == {"effort": "xhigh"}


def test_anthropic_adaptive_thinking_to_openai_effort() -> None:
    base = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    assert upstream.to_openai_request({**base, "thinking": {"type": "adaptive"}, "output_config": {"effort": "xhigh"}})["reasoning_effort"] == "xhigh"
    assert upstream.to_openai_request({**base, "thinking": {"type": "adaptive"}})["reasoning_effort"] == "high"
    assert upstream.to_openai_request({**base, "thinking": {"type": "enabled", "budget_tokens": 4096}})["reasoning_effort"] == "medium"
    assert "reasoning_effort" not in upstream.to_openai_request({**base, "thinking": {"type": "disabled"}})
    assert upstream.to_openai_request({**base, "output_config": {"effort": "low"}})["reasoning_effort"] == "low"


def test_anthropic_outbound_enabled_to_adaptive_for_new_models() -> None:
    new = upstream._anthropic_outbound({
        "model": "claude-opus-5-6",
        "thinking": {"type": "enabled", "budget_tokens": 8192, "display": "summarized"},
        "messages": [],
    })
    assert new["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert new["output_config"] == {"effort": "medium"}
    legacy = upstream._anthropic_outbound({
        "model": "claude-opus-4-5", "thinking": {"type": "enabled", "budget_tokens": 8192}, "messages": [],
    })
    assert legacy["thinking"] == {"type": "enabled", "budget_tokens": 8192}
    mid = upstream._anthropic_outbound({
        "model": "claude-sonnet-4-6", "thinking": {"type": "enabled", "budget_tokens": 4096}, "messages": [],
    })
    assert mid["thinking"]["type"] == "enabled"


def test_claude_code_prefix_respects_breakpoint_limit() -> None:
    from relayhub.gateway.upstream import ensure_claude_code_body

    payload = {
        "model": "claude-opus-5-6",
        "system": [{"type": "text", "text": "sys", "cache_control": {"type": "ephemeral"}}],
        "tools": [{"name": "t", "input_schema": {"type": "object"}, "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "a", "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": "b", "cache_control": {"type": "ephemeral"}},
        ]}],
    }
    assert upstream._count_cache_control(payload) == 4
    out = ensure_claude_code_body(payload)
    assert "cache_control" not in out["system"][0]  # 前缀块不再多占一个断点
    assert upstream._count_cache_control(out) == 4
    # 完全没有断点时仍给前缀加（保持原行为）
    out2 = ensure_claude_code_body({"model": "claude-opus-5-6", "messages": []})
    assert out2["system"][0]["cache_control"] == {"type": "ephemeral"}
