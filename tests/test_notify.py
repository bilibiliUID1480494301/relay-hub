# -*- coding: utf-8 -*-
"""告警推送通道：webhook / Bark / Gotify / 邮件。

重点不是"能不能发"，而是：
* 一个通道挂了不能拖累其它通道；
* 密钥不能回显；
* 客户端离线时也得收到（这就是要离线通道的原因）。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from relayhub.gateway import notify


class _Sink(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - 老版 Bark 的降级路径
        type(self).seen.append({"method": "GET", "path": self.path})
        body = b'{"code":200}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        type(self).seen.append({"method": "POST", "path": self.path,
                                "body": json.loads(raw or b"{}"),
                                "auth": self.headers.get("Authorization")})
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def sink():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Sink.seen.clear()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _event() -> dict:
    return notify.render_event("quota_critical", "dev", 40, 1000)


def test_webhook_payload_and_token(sink: str) -> None:
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="webhook", name="hook",
                       cfg={"url": sink + "/hook", "token": "secret-token"}),
    ])
    results = notify.dispatch(cfg, _event())
    assert results[0]["ok"] is True
    sent = _Sink.seen[-1]
    assert sent["path"] == "/hook" and sent["auth"] == "Bearer secret-token"
    assert sent["body"]["type"] == "quota_critical"
    assert "额度即将耗尽" in sent["body"]["text"]
    assert sent["body"]["data"]["remaining"] == 40


def test_gotify_and_bark(sink: str) -> None:
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="gotify", name="gotify",
                       cfg={"url": sink, "token": "gt", "priority": 9}),
        notify.Channel(kind="bark", name="bark",
                       cfg={"server": sink, "key": "bk", "title": "站点告警"}),
    ])
    results = notify.dispatch(cfg, _event())
    assert all(r["ok"] for r in results), results
    gotify = [s for s in _Sink.seen if s["path"].startswith("/message?token=gt")]
    assert gotify and gotify[0]["body"]["priority"] == 9
    bark = [s for s in _Sink.seen if s["path"] == "/push"]
    assert bark and bark[0]["body"]["device_key"] == "bk"
    assert bark[0]["body"]["level"] == "timeSensitive"      # critical 走时效性通知


def test_one_broken_channel_does_not_block_others(sink: str) -> None:
    cfg = notify.NotifyConfig(enabled=True, timeout=2.0, channels=[
        notify.Channel(kind="webhook", name="dead", cfg={"url": "http://127.0.0.1:9/x"}),
        notify.Channel(kind="webhook", name="alive", cfg={"url": sink + "/ok"}),
    ])
    results = notify.dispatch(cfg, _event())
    by_name = {r["channel"]: r for r in results}
    assert by_name["dead"]["ok"] is False
    assert by_name["alive"]["ok"] is True
    assert _Sink.seen[-1]["path"] == "/ok"


def test_email_uses_smtp(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            sent.append({"host": host, "port": port})

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def login(self, user, password):
            sent[-1]["login"] = (user, password)

        def send_message(self, message):
            sent[-1]["subject"] = message["Subject"]
            sent[-1]["to"] = message["To"]

    monkeypatch.setattr(notify.smtplib, "SMTP_SSL", FakeSMTP)
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="email", name="mail", cfg={
            "smtp_host": "smtp.example.com", "to": "boss@example.com",
            "username": "bot@example.com", "password": "pw",
        }),
    ])
    results = notify.dispatch(cfg, _event())
    assert results[0]["ok"] is True
    assert sent[0]["login"] == ("bot@example.com", "pw")
    assert sent[0]["to"] == "boss@example.com"


def test_disabled_config_sends_nothing(sink: str) -> None:
    cfg = notify.NotifyConfig(enabled=False, channels=[
        notify.Channel(kind="webhook", name="hook", cfg={"url": sink + "/x"}),
    ])
    assert notify.dispatch(cfg, _event()) == []
    assert _Sink.seen == []


def test_unknown_channel_is_reported_not_raised() -> None:
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="carrier-pigeon", name="pigeon"),
    ])
    results = notify.dispatch(cfg, _event())
    assert results[0]["ok"] is False and "未知通道" in results[0]["detail"]


def test_public_masks_secrets() -> None:
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="gotify", name="g", cfg={"url": "http://x", "token": "abcdef123456"}),
        notify.Channel(kind="email", name="m",
                       cfg={"smtp_host": "h", "to": "a@b.c", "password": "hunter2"}),
    ])
    text = json.dumps(notify.public(cfg), ensure_ascii=False)
    assert "abcdef123456" not in text and "hunter2" not in text
    assert "***" in text
    # 非密钥字段照常展示
    assert "smtp_host" in text


def test_config_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "notify.json"
    cfg = notify.NotifyConfig(enabled=True, channels=[
        notify.Channel(kind="gotify", name="g", cfg={"url": "http://x", "token": "t"}),
    ])
    notify.save(path, cfg)
    loaded = notify.load(path)
    assert loaded.enabled and loaded.channels[0].kind == "gotify"
    assert loaded.channels[0].cfg["token"] == "t"
