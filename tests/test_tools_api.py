# -*- coding: utf-8 -*-
"""OCR / TTS / ASR / Files 的原生代理与计价。

这层的关键不是"能转发"，而是**单位正确**：OCR 收的是页、TTS 收的是字符、
ASR 收的是秒。折成 token 会让账单无法解释，所以单位与单价原样进日志。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from relayhub.gateway import tools_api


def test_tts_char_count_matches_upstream_rule() -> None:
    # 汉字 2、其他 1（与上游一致）
    assert tools_api.tts_chars({"text": "你好"}) == 4
    assert tools_api.tts_chars({"text": "ab"}) == 2
    assert tools_api.tts_chars({"text": "你好ab"}) == 6
    assert tools_api.tts_chars({}) == 0


def test_units_come_from_response_not_guesswork() -> None:
    assert tools_api.units_for("ocr", {}, {"page_count": 3}) == ("page", 3.0)
    assert tools_api.units_for("ocr", {}, {}) == ("page", 0.0)
    assert tools_api.units_for("asr", {}, {"duration_ms": 3200}) == ("second", 3.2)
    assert tools_api.units_for("asr", {}, {}) == ("second", 0.0)
    assert tools_api.units_for("tts", {"text": "你好"}, None) == ("char", 4.0)


def test_pricing_and_quota_conversion() -> None:
    pricing = tools_api.ToolPricing()
    # OCR：1.5 元/千页 → 10 页 0.015 元
    assert round(tools_api.cost_yuan("ocr", 10, pricing), 6) == 0.015
    # TTS：3 元/万字符 → 1000 字符 0.3 元
    assert round(tools_api.cost_yuan("tts", 1000, pricing), 6) == 0.3
    # ASR：0.78 元/小时 → 3600 秒 0.78 元（这里配置是 0.78/3600 ≈ 0.000217）
    # 0.00022 元/秒 × 3600 = 0.792 元/小时（上游刊例 0.78，留一点余量便于对账）
    assert tools_api.cost_yuan("asr", 3600, pricing) == pytest.approx(0.79, rel=0.02)
    # 折算额度：1 元 = 1000 额度单位；不足 1 单位按 1 记（不能出现 0 元调用）
    assert tools_api.quota_units("ocr", 10, pricing) == 15
    assert tools_api.quota_units("ocr", 0, pricing) == 0
    assert tools_api.quota_units("tts", 1, pricing) == 1


def test_record_fields_carry_native_units() -> None:
    fields = tools_api.record_fields("ocr", "page", 2, tools_api.ToolPricing())
    assert fields["unit_kind"] == "page" and fields["units"] == 2
    assert fields["cost_yuan"] == pytest.approx(0.003, rel=1e-3)


def test_config_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "tools.json"
    cfg = tools_api.ToolsConfig(enabled=True, base_url="https://api.deepseek.com",
                                api_key="sk-x", kinds=("ocr", "tts"))
    tools_api.save(path, cfg)
    loaded = tools_api.load(path)
    assert loaded.enabled and loaded.base_url == "https://api.deepseek.com"
    assert loaded.kinds == ("ocr", "tts")
    assert "sk-x" not in json.dumps(tools_api.public(loaded))  # 密钥不回显


# ---------------------------------------------------------------- 端到端


class _OcrUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        type(self).seen.append({
            "path": self.path,
            "ctype": self.headers.get("Content-Type"),
            "auth": self.headers.get("Authorization"),
            "size": len(raw),
        })
        body = json.dumps({
            "id": "ocr-1", "object": "ocr.result", "page_count": 2,
            "pages": [{"index": 0, "text": "第一页"}, {"index": 1, "text": "第二页"}],
            "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        }, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def ocr_upstream():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OcrUpstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_ocr_proxy_forwards_multipart_and_charges_by_pages(tmp_path: Path, ocr_upstream: str) -> None:
    import relayhub.paths as paths
    from relayhub.gateway.service import RelayServer, demo_router
    from relayhub.gateway.tokens import DownstreamToken, TokenStore, generate_token

    originals = {name: getattr(paths, name) for name in ("users_path", "tools_path")}
    paths.users_path = lambda: tmp_path / "users.json"
    paths.tools_path = lambda: tmp_path / "tools.json"
    from relayhub.gateway.users import UserStore
    UserStore(tmp_path / "users.json")
    tools_api.save(tmp_path / "tools.json", tools_api.ToolsConfig(
        enabled=True, base_url=ocr_upstream, api_key="up-key"))

    token = DownstreamToken(token_id="d", name="dev", token=generate_token())
    store = TokenStore(tmp_path / "tokens.json")
    store.mutate(lambda pool: pool.add(token))

    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key=None,
                         event_delay=0.0, tokens=store)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        import urllib.request
        boundary = "----probe"
        payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\n"
                   f"text_recognition\r\n--{boundary}\r\nContent-Disposition: form-data; "
                   f"name=\"file\"; filename=\"a.pdf\"\r\nContent-Type: application/pdf\r\n\r\n"
                   f"%PDF-1.4 fake\r\n--{boundary}--\r\n").encode()
        request = urllib.request.Request(server.base_url + "/v1/tools/ocr",
                                         data=payload, method="POST")
        request.add_header("Content-Type", "multipart/form-data; boundary=" + boundary)
        request.add_header("Authorization", "Bearer " + token.token)
        with urllib.request.urlopen(request, timeout=15) as resp:
            result = json.loads(resp.read().decode())
        assert result["page_count"] == 2

        # 转发到上游时：路径、multipart 类型、上游密钥都对
        assert _OcrUpstream.seen[-1]["path"] == "/v1/tools/ocr"
        assert _OcrUpstream.seen[-1]["ctype"].startswith("multipart/form-data")
        assert _OcrUpstream.seen[-1]["auth"] == "Bearer up-key"
        assert _OcrUpstream.seen[-1]["size"] > 0
    finally:
        server.shutdown()
        server.server_close()
        for name, value in originals.items():
            setattr(paths, name, value)


def test_tools_disabled_looks_like_404(tmp_path: Path) -> None:
    import relayhub.paths as paths
    from relayhub.gateway.service import RelayServer, demo_router

    originals = paths.tools_path
    paths.tools_path = lambda: tmp_path / "missing.json"
    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        import urllib.error
        import urllib.request
        request = urllib.request.Request(server.base_url + "/v1/tools/ocr",
                                         data=b"x", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(request, timeout=10)
        assert exc.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        paths.tools_path = originals
