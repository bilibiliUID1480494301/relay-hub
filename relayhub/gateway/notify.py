"""告警推送通道：webhook / Bark / Gotify / 邮件。

为什么不止 WebSocket：WS 要求客户端**在线**——手机锁屏、App 被杀就收不到。
额度耗尽这种事件恰恰发生在"没在看"的时候，所以必须有离线通道。

四条约定：

1. **通道互不阻塞**：一个通道失败不影响其它通道，也不影响主请求；
2. **失败不重试到天荒地老**：单次请求超时即记失败，由下一轮告警再试；
3. **密钥不回显**：`public()` 只给打码后的形状，管理面改配置时留空表示"不改"；
4. **纯标准库**：HTTP 用 urllib，邮件用 smtplib，不引入依赖。
"""

from __future__ import annotations

import json
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable

from .atomicio import write_json_atomic

KINDS = ("webhook", "bark", "gotify", "email")
DEFAULT_TIMEOUT = 8.0
SECRET_KEYS = ("token", "key", "password", "url", "to")


@dataclass
class Channel:
    kind: str
    name: str = ""
    enabled: bool = True
    cfg: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name, "enabled": self.enabled,
                "cfg": dict(self.cfg)}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Channel":
        kind = str(raw.get("kind") or "").strip().lower()
        cfg = raw.get("cfg") if isinstance(raw.get("cfg"), dict) else {}
        return cls(kind=kind if kind in KINDS else "webhook",
                   name=str(raw.get("name") or kind)[:40],
                   enabled=bool(raw.get("enabled", True)),
                   cfg={str(k): v for k, v in cfg.items()})


@dataclass
class NotifyConfig:
    enabled: bool = False
    timeout: float = DEFAULT_TIMEOUT
    channels: list[Channel] = field(default_factory=list)


def load(path: Path) -> NotifyConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return NotifyConfig()
    channels = [Channel.from_dict(item) for item in (raw.get("channels") or [])
                if isinstance(item, dict)]
    return NotifyConfig(
        enabled=bool(raw.get("enabled")),
        timeout=min(30.0, max(2.0, float(raw.get("timeout") or DEFAULT_TIMEOUT))),
        channels=channels,
    )


def save(path: Path, cfg: NotifyConfig) -> None:
    write_json_atomic(Path(path), {
        "enabled": cfg.enabled,
        "timeout": cfg.timeout,
        "channels": [c.to_dict() for c in cfg.channels],
    })


def public(cfg: NotifyConfig) -> dict[str, Any]:
    """管理面回读：密钥只给"有没有"，不给值。"""
    rows = []
    for channel in cfg.channels:
        masked = {}
        for key, value in channel.cfg.items():
            if key in SECRET_KEYS and value:
                text = str(value)
                masked[key] = text[:6] + "***" if len(text) > 6 else "***"
            else:
                masked[key] = value
        rows.append({"kind": channel.kind, "name": channel.name,
                     "enabled": channel.enabled, "cfg": masked})
    return {"enabled": cfg.enabled, "timeout": cfg.timeout, "channels": rows}


# ---------------------------------------------------------------- 传输


def _post_json(url: str, payload: dict[str, Any], timeout: float,
               headers: dict[str, str] | None = None) -> int:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json; charset=utf-8")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        resp.read(4096)
        return resp.status


def _send_webhook(channel: Channel, event: dict[str, Any], timeout: float) -> str:
    url = str(channel.cfg.get("url") or "")
    if not url.startswith(("http://", "https://")):
        raise ValueError("webhook 需要 http(s) 地址")
    headers = {}
    token = str(channel.cfg.get("token") or "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = {
        "type": event.get("type", ""),
        "text": event.get("text", ""),
        "data": {k: v for k, v in event.items() if k not in ("type", "text")},
        "ts": round(time.time(), 3),
    }
    status = _post_json(url, payload, timeout, headers)
    return f"HTTP {status}"


def _send_bark(channel: Channel, event: dict[str, Any], timeout: float) -> str:
    server = str(channel.cfg.get("server") or "https://api.day.app").rstrip("/")
    key = str(channel.cfg.get("key") or "")
    if not key:
        raise ValueError("bark 缺少 key")
    title = str(channel.cfg.get("title") or "relay-hub")
    payload = {
        "title": title,
        "body": str(event.get("text") or ""),
        "group": str(channel.cfg.get("group") or "relayhub"),
        "level": "timeSensitive" if event.get("type") == "quota_critical" else "active",
    }
    status = _post_json(f"{server}/push", {"device_key": key, **payload}, timeout)
    if status >= 400:
        # 老版本 Bark 只认 GET /<key>/<title>/<body>
        query = urllib.parse.urlencode({"title": payload["title"], "body": payload["body"],
                                        "group": payload["group"]})
        url = f"{server}/{key}/{urllib.parse.quote(payload['title'])}/{urllib.parse.quote(payload['body'])}?{query}"
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            resp.read(4096)
            return f"HTTP {resp.status}"
    return f"HTTP {status}"


def _send_gotify(channel: Channel, event: dict[str, Any], timeout: float) -> str:
    base = str(channel.cfg.get("url") or "").rstrip("/")
    token = str(channel.cfg.get("token") or "")
    if not base or not token:
        raise ValueError("gotify 需要 url 与 token")
    payload = {
        "title": str(channel.cfg.get("title") or "relay-hub"),
        "message": str(event.get("text") or ""),
        "priority": int(channel.cfg.get("priority") or (8 if event.get("type") == "quota_critical" else 4)),
    }
    url = f"{base}/message?token={urllib.parse.quote(token)}"
    status = _post_json(url, payload, timeout)
    return f"HTTP {status}"


def _send_email(channel: Channel, event: dict[str, Any], timeout: float) -> str:
    cfg = channel.cfg
    host = str(cfg.get("smtp_host") or "")
    to = str(cfg.get("to") or "")
    if not host or not to:
        raise ValueError("email 需要 smtp_host 与 to")
    port = int(cfg.get("smtp_port") or 465)
    user = str(cfg.get("username") or "")
    password = str(cfg.get("password") or "")
    sender = str(cfg.get("from") or user)
    message = EmailMessage()
    message["Subject"] = str(cfg.get("subject") or "relay-hub 告警")
    message["From"] = sender
    message["To"] = to
    message.set_content(str(event.get("text") or ""))
    if cfg.get("ssl", True):
        with smtplib.SMTP_SSL(host, port, timeout=timeout,
                              context=ssl.create_default_context()) as client:
            if user:
                client.login(user, password)
            client.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as client:
            client.starttls(context=ssl.create_default_context())
            if user:
                client.login(user, password)
            client.send_message(message)
    return f"SMTP {host}"


SENDERS: dict[str, Callable[[Channel, dict[str, Any], float], str]] = {
    "webhook": _send_webhook,
    "bark": _send_bark,
    "gotify": _send_gotify,
    "email": _send_email,
}


def dispatch(cfg: NotifyConfig, event: dict[str, Any],
             *, only: str = "") -> list[dict[str, Any]]:
    """向所有启用的通道推送。返回每通道结果（成功/失败原因）。

    任何异常都被收敛成结果行：告警失败不该把调用方（记账/请求路径）带崩。
    """
    if not cfg.enabled:
        return []
    results = []
    for channel in cfg.channels:
        if not channel.enabled or (only and channel.kind != only):
            continue
        sender = SENDERS.get(channel.kind)
        started = time.perf_counter()
        if sender is None:
            results.append({"channel": channel.name, "kind": channel.kind,
                            "ok": False, "detail": f"未知通道 {channel.kind}"})
            continue
        try:
            detail = sender(channel, event, cfg.timeout)
            ok = True
        except Exception as exc:  # noqa: BLE001 - 单通道失败不影响其它通道
            detail = f"{type(exc).__name__}: {exc}"[:160]
            ok = False
        results.append({"channel": channel.name, "kind": channel.kind, "ok": ok,
                        "detail": detail,
                        "ms": round((time.perf_counter() - started) * 1000, 1)})
    return results


def render_event(kind: str, token: str, remaining: int, quota: int) -> dict[str, Any]:
    """把额度事件渲染成人能读的一句话。"""
    if kind == "quota_critical":
        head = "额度即将耗尽"
    elif kind == "quota_low":
        head = "额度偏低"
    else:
        head = kind
    if remaining < 0 or quota <= 0:
        detail = "不限额度"
    else:
        percent = round(remaining / quota * 100) if quota else 0
        detail = f"剩余 {remaining}/{quota}（{percent}%）"
    return {"type": kind, "token": token, "remaining": remaining, "quota": quota,
            "text": f"{head}：令牌 {token} {detail}"}
