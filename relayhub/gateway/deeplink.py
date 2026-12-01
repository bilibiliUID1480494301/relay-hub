"""一键配置深链：把 base_url + key + 模型编码成各客户端认的 URI。

为什么值得做：用户抄 base_url、key、模型名到手抖是常态，尤其是 CLI 工具
（Claude Code / Codex）要改好几处配置。深链把这一步变成"点一下"。

约束：

1. **只生成字符串**，不落盘、不缓存、不记录——深链里含真实 key；
2. **按客户端各自的协议生成**，不搞"统一格式再让客户端猜"；
3. **不知道格式的不硬编**（如浏览器扩展「流畅阅读」），宁可不出。

各协议出处见 `docs/DEEPLINK.md`。
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from dataclasses import dataclass
from typing import Any

CLIENTS = ("ccswitch", "deepchat", "aionui", "ama", "lobe", "aiaw")


@dataclass
class Config:
    base_url: str          # 形如 https://station.example
    api_key: str
    model: str = ""
    site_name: str = "relay-hub"

    @property
    def openai_base(self) -> str:
        return self.base_url.rstrip("/") + "/v1"


def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _b64(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def ccswitch(cfg: Config, *, app: str = "claude") -> str:
    """CC Switch：`ccswitch://import?resource=provider&app=...`

    app 取值：claude（Anthropic 格式）/ codex / gemini / grok / opencode 等，
    由 CC Switch 按 app 决定用哪套协议与字段。
    """
    params = {
        "resource": "provider",
        "app": app,
        "name": cfg.site_name,
        "homepage": cfg.base_url,
        "endpoint": cfg.openai_base if app != "claude" else cfg.base_url.rstrip("/"),
        "apiKey": cfg.api_key,
        "configFormat": "anthropic" if app == "claude" else "openai",
        "enabled": "true",
    }
    if cfg.model:
        params["model"] = cfg.model
    return "ccswitch://import?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)


def deepchat(cfg: Config) -> str:
    """DeepChat：`deepchat://provider/install?v=1&data=<urlsafe-base64 JSON>`"""
    data = {
        "v": 1,
        "provider": {
            "name": cfg.site_name,
            "type": "openai",
            "baseUrl": cfg.openai_base,
            "apiKey": cfg.api_key,
            "models": [cfg.model] if cfg.model else [],
        },
    }
    return f"deepchat://provider/install?v=1&data={_b64(data)}"


def aionui(cfg: Config) -> str:
    """AionUI：`aionui://provider/install?...`（v1.8.20 起）"""
    params = {
        "name": cfg.site_name,
        "type": "openai",
        "baseUrl": cfg.openai_base,
        "apiKey": cfg.api_key,
    }
    if cfg.model:
        params["model"] = cfg.model
    return "aionui://provider/install?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)


def ama(cfg: Config) -> str:
    """AMA 问天：`ama://set-api-key?server=<地址>&key=<key>`"""
    return "ama://set-api-key?" + urllib.parse.urlencode(
        {"server": cfg.openai_base, "key": cfg.api_key}, quote_via=urllib.parse.quote
    )


def lobe(cfg: Config) -> str:
    """Lobe Chat：网页深链，把配置放进 keyVaults。

    走 https://lobehub.com/... 而不是自定义协议：Lobe 是网页应用，
    没有注册 URI scheme，硬编一个只会得到"打不开"。
    """
    payload = {
        "provider": "openai",
        "name": cfg.site_name,
        "baseURL": cfg.openai_base,
        "apiKey": cfg.api_key,
    }
    if cfg.model:
        payload["model"] = cfg.model
    return "https://chat-preview.lobehub.com/?settings=" + _b64(payload)


def aiaw(cfg: Config) -> str:
    """AI as Workspace：`https://aiaw.app/set-provider?...`（网页深链）"""
    params = {"provider": "openai", "baseUrl": cfg.openai_base, "apiKey": cfg.api_key,
              "name": cfg.site_name}
    if cfg.model:
        params["model"] = cfg.model
    return "https://aiaw.app/set-provider?" + urllib.parse.urlencode(
        params, quote_via=urllib.parse.quote
    )


BUILDERS = {
    "ccswitch": ccswitch,
    "deepchat": deepchat,
    "aionui": aionui,
    "ama": ama,
    "lobe": lobe,
    "aiaw": aiaw,
}

LABELS = {
    "ccswitch": "CC Switch（Claude Code / Codex / Gemini CLI 等）",
    "deepchat": "DeepChat",
    "aionui": "AionUI",
    "ama": "AMA 问天",
    "lobe": "Lobe Chat",
    "aiaw": "AI as Workspace",
}


def build(cfg: Config, client: str, *, app: str = "claude") -> str:
    client = (client or "").strip().lower()
    builder = BUILDERS.get(client)
    if builder is None:
        raise ValueError(f"不支持的客户端：{client}")
    if client == "ccswitch":
        return ccswitch(cfg, app=app)
    return builder(cfg)


def all_links(cfg: Config, *, app: str = "claude") -> list[dict[str, str]]:
    rows = []
    for client in CLIENTS:
        try:
            rows.append({"client": client, "label": LABELS[client],
                         "uri": build(cfg, client, app=app)})
        except ValueError:
            continue
    return rows
