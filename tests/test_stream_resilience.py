# -*- coding: utf-8 -*-
"""流式健壮性：思维链透传、块序、客户端断开归因。

背景（2026-12-16 线上故障复盘）：
  * 上游 OpenAI 兼容模型返回 reasoning_content，单向翻译回 OpenAI 客户端时
    thinking_delta 被丢掉 → 长思考期间客户端收不到任何字节，超时断开；
  * 客户端断开与上游断流共用同一个 OSError 分支 → 一律记成
    "stream interrupted" 失败并扣预扣，错误率虚高；
  * 非流式写响应失败会触发 do_POST 兜底，为同一 req_id 再记一条 500。
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from relayhub.gateway import reqlog, usageagg
try:  # 私有树暂未收编 logstats（另有统计路径）
    from relayhub.gateway import logstats
except ImportError:  # pragma: no cover
    logstats = None  # type: ignore[assignment]
from relayhub.gateway.pool import PROTOCOL_OPENAI_CHAT, KeyPool, UpstreamKey
from relayhub.gateway.router import KeyPoolRouter
from relayhub.gateway.service import RelayHandler
from relayhub.gateway.upstream import UpstreamError

from tests.support import gateway_for


class _ReasoningUpstream(BaseHTTPRequestHandler):
    """OpenAI 方言上游：先吐 reasoning_content，再吐正文。"""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        return

    def _chunk(self, text: str) -> None:
        data = text.encode("utf-8")
        self.wfile.write(f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n")
        self.wfile.flush()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        body = json.loads(raw.decode("utf-8") or "{}")
        if body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            chunks = [
                {"choices": [{"index": 0, "delta": {"reasoning_content": "先想"}}]},
                {"choices": [{"index": 0, "delta": {"reasoning_content": "再想"}}]},
                {"choices": [{"index": 0, "delta": {"content": "答案"}}]},
                {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
                {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12}},
            ]
            for item in chunks:
                self._chunk("data: " + json.dumps(item, ensure_ascii=False) + "\n\n")
            self._chunk("data: [DONE]\n\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        payload = json.dumps({
            "id": "chatcmpl-up",
            "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "答案", "reasoning_content": "先想再想",
            }}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12},
        }, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _Gate:
    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ReasoningUpstream)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.key = UpstreamKey(
            key_id="k", label="think", base_url=f"http://127.0.0.1:{self.server.server_address[1]}",
            api_key="k", protocol=PROTOCOL_OPENAI_CHAT, models=("glm-5.2",),
        )

    def __enter__(self) -> str:
        self.thread.start()
        self._ctx = gateway_for(KeyPoolRouter(KeyPool([self.key])), "k")
        return self._ctx.__enter__()

    def __exit__(self, *exc: object) -> None:
        self._ctx.__exit__(*exc)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _request(url: str, payload: dict, *, headers: dict | None = None, timeout: int = 15):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    return urllib.request.urlopen(req, timeout=timeout)


def test_openai_stream_keeps_reasoning_content() -> None:
    with _Gate() as base:
        resp = _request(
            f"{base}/v1/chat/completions",
            {"model": "glm-5.2", "messages": [{"role": "user", "content": "hi"}], "stream": True},
            headers={"Authorization": "Bearer k"},
        )
        with resp:
            raw = resp.read().decode("utf-8")
    chunks = []
    for line in raw.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            chunks.append(json.loads(line[6:]))
    reasoning = ""
    content = ""
    for item in chunks:
        delta = ((item.get("choices") or [{}])[0]).get("delta") or {}
        reasoning += str(delta.get("reasoning_content") or "")
        content += str(delta.get("content") or "")
    assert reasoning == "先想再想", "thinking_delta 在 OpenAI SSE 里被丢掉了"
    assert "答案" in content
    assert "data: [DONE]" in raw


def test_openai_nonstream_keeps_reasoning_content() -> None:
    with _Gate() as base:
        resp = _request(
            f"{base}/v1/chat/completions",
            {"model": "glm-5.2", "messages": [{"role": "user", "content": "hi"}]},
            headers={"Authorization": "Bearer k"},
        )
        with resp:
            data = json.loads(resp.read().decode("utf-8"))
    message = data["choices"][0]["message"]
    assert message.get("reasoning_content") == "先想再想"
    assert message.get("content") == "答案"


def test_anthropic_stream_closes_thinking_block_before_text() -> None:
    with _Gate() as base:
        resp = _request(
            f"{base}/v1/messages",
            {"model": "glm-5.2", "max_tokens": 16, "stream": True,
             "messages": [{"role": "user", "content": "hi"}]},
            headers={"x-api-key": "k", "anthropic-version": "2023-06-01"},
        )
        with resp:
            raw = resp.read().decode("utf-8")
    events: list[tuple[str, dict]] = []
    for block in raw.strip().split("\n\n"):
        name = ""
        data = None
        for line in block.splitlines():
            if line.startswith("event: "):
                name = line[len("event: "):].strip()
            elif line.startswith("data: "):
                data = json.loads(line[len("data: "):])
        if name and data is not None:
            events.append((name, data))

    starts = [(p.get("index"), (p.get("content_block") or {}).get("type"))
              for n, p in events if n == "content_block_start"]
    stops = [p.get("index") for n, p in events if n == "content_block_stop"]
    assert starts == [(0, "thinking"), (1, "text")]
    assert stops == [0, 1], f"块必须顺序关闭，实际 stops={stops}"
    names = [n for n, _ in events]
    stop0 = names.index("content_block_stop")
    start1 = next(i for i, (n, p) in enumerate(events)
                  if n == "content_block_start" and p.get("index") == 1)
    assert stop0 < start1, "thinking 块未关闭就开了文本块"
    assert names[-1] == "message_stop"


def _dummy_handler() -> RelayHandler:
    handler = object.__new__(RelayHandler)
    handler._begin_sse = lambda: None  # type: ignore[method-assign]
    handler._end_chunks = lambda: None  # type: ignore[method-assign]
    return handler


class _StubOutcome:
    model = "glm-5.2"

    def __init__(self, events) -> None:
        self.events = events


def test_emit_stream_classifies_client_close() -> None:
    closed = {"v": False}

    def events():
        try:
            yield ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                           "delta": {"type": "text_delta", "text": "a"}})
        finally:
            closed["v"] = True

    handler = _dummy_handler()

    def boom(text: str) -> None:
        raise BrokenPipeError(32, "Broken pipe")

    handler._sse_raw = boom  # type: ignore[method-assign]
    handler._sse = lambda event, payload: handler._sse_raw("")  # type: ignore[method-assign]
    state, detail = handler._emit_stream(_StubOutcome(events()), "anthropic")
    assert state == "client_closed" and detail == ""
    assert closed["v"] is True, "客户端断开后必须显式关闭上游生成器"


def test_emit_stream_classifies_upstream_error() -> None:
    closed = {"v": False}

    def events():
        try:
            raise UpstreamError(0, "连接上游失败：read timeout", True)
            yield  # pragma: no cover
        finally:
            closed["v"] = True

    handler = _dummy_handler()
    handler._sse_raw = lambda text: None  # type: ignore[method-assign]
    handler._sse = lambda event, payload: None  # type: ignore[method-assign]
    state, detail = handler._emit_stream(_StubOutcome(events()), "anthropic")
    assert state == "upstream_error"
    assert "UpstreamError" in detail and "read timeout" in detail
    assert closed["v"] is True


def test_note_client_closed_logs_once_and_marks_cancelled() -> None:
    handler = object.__new__(RelayHandler)
    calls: list[dict] = []
    handler._req_logged = False  # type: ignore[attr-defined]
    handler._req_ctx = {  # type: ignore[attr-defined]
        "started": time.monotonic(), "dialect": "openai", "model": "m",
        "stream": False, "identity": None,
    }
    handler._log_request = lambda **kw: calls.append(kw)  # type: ignore[method-assign]
    handler._note_client_closed(BrokenPipeError(32, "pipe"))
    assert len(calls) == 1
    assert calls[0]["cancelled"] is True
    assert calls[0]["reason"] == "client closed"
    assert calls[0]["status"] == 499
    # 已经记过明细（例如同步响应已记账、随后写响应才断）→ 绝不补第二条 500
    handler._req_logged = True  # type: ignore[attr-defined]
    handler._note_client_closed(BrokenPipeError(32, "pipe"))
    assert len(calls) == 1


def test_do_post_broken_pipe_is_not_unhandled_500() -> None:
    handler = object.__new__(RelayHandler)
    handler.path = "/v1/chat/completions"
    handler._begin_request = lambda: "rid"  # type: ignore[method-assign]
    handler._try_admin = lambda method: False  # type: ignore[method-assign]
    handler._error = lambda *a, **k: None  # type: ignore[method-assign]

    def broken() -> None:
        raise BrokenPipeError(32, "Broken pipe")

    handler._post = broken  # type: ignore[method-assign]
    seen = {"unhandled": 0, "closed": 0}
    handler._note_unhandled = lambda exc: seen.__setitem__("unhandled", seen["unhandled"] + 1)  # type: ignore[method-assign]
    handler._note_client_closed = lambda exc: seen.__setitem__("closed", seen["closed"] + 1)  # type: ignore[method-assign]
    handler.do_POST()
    assert seen == {"unhandled": 0, "closed": 1}


def test_cancelled_entries_not_counted_as_failed(tmp_path) -> None:
    path = tmp_path / "requests.jsonl"
    reqlog.record(path, ok=True, token="a", model="m", tokens_in=1, tokens_out=1)
    reqlog.record(path, ok=False, token="a", model="m", status=499,
                  reason="client closed", cancelled=True)
    entries = reqlog.tail(path)
    assert entries[1].get("cancelled") is True
    summary = reqlog.summarize(entries)
    assert summary["window"]["requests"] == 2
    assert summary["window"]["ok"] == 1
    assert summary["window"]["failed"] == 0
    assert summary["window"]["cancelled"] == 1
    assert summary["by_token"]["a"]["failed"] == 0
    assert summary["by_token"]["a"]["cancelled"] == 1
    if logstats is not None:
        stats = logstats.summarize(entries, now=time.time() + 1)
        assert stats["failed"] == 0
        assert stats["cancelled"] == 1
        assert stats["fail_rate"] == 0.0
    agg = usageagg.aggregate(entries)
    assert agg["total"]["failed"] == 0 and agg["total"]["cancelled"] == 1
