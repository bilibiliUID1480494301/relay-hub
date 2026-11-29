"""OCR / TTS / ASR / Files 的原生代理。

为什么单独一层，而不是塞进对话链路：

* 这三个端点的计价单位是**页 / 字符 / 秒**，与 token 记账不是一回事。
  硬把它们折成 token 会得到一个既不能解释、也无法对账的数字；
* 传输形态也不同：OCR/ASR 是 `multipart/form-data` 上传，TTS 回的是**二进制音频**，
  与现有的 JSON/SSE 转发链路没有交集；
* 但它们的鉴权、配额、黑名单、审计与对话链路完全一样，所以只共享这些。

计费口径（管理面 `tools.json` 配）：

    成本(元) = 页数 × ocr_per_page
             = 千字符 × tts_per_1k_chars
             = 秒数 × asr_per_second

再按 `quota_per_yuan` 折算成用户额度单位扣减。**单位与单价原样记进 reqlog**
（`unit_kind` / `units` / `unit_price`），对账时不需要反推。
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import money
from .atomicio import write_json_atomic

# 与上游一致的上传上限；超过直接 413，不先读进内存
MAX_UPLOAD = 100 * 1024 * 1024
KINDS = ("ocr", "tts", "asr", "files")


@dataclass
class ToolPricing:
    ocr_per_page: float = 0.0015      # 元/页（上游 1.5 元/千页）
    tts_per_1k_chars: float = 0.3     # 元/千字符（上游 3 元/万字符）
    asr_per_second: float = 0.00022   # 元/秒（上游 0.78 元/小时）
    quota_per_yuan: float = 1000.0    # 1 元 = 多少额度单位


@dataclass
class ToolsConfig:
    enabled: bool = False
    base_url: str = ""
    api_key: str = ""
    timeout: float = 300.0
    pricing: ToolPricing = field(default_factory=ToolPricing)
    # 允许哪些端点；默认全开（enabled 已是一级开关）
    kinds: tuple[str, ...] = KINDS
    # 每个 kind 对应的上游路径；缺省用 DeepSeek 原生 /v1/tools/*
    paths: dict[str, str] = field(default_factory=dict)


def load(path: Path) -> ToolsConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ToolsConfig()
    price = raw.get("pricing") or {}
    return ToolsConfig(
        enabled=bool(raw.get("enabled")),
        base_url=str(raw.get("base_url") or "").rstrip("/"),
        api_key=str(raw.get("api_key") or ""),
        timeout=float(raw.get("timeout") or 300.0),
        pricing=ToolPricing(
            ocr_per_page=float(price.get("ocr_per_page", 0.0015)),
            tts_per_1k_chars=float(price.get("tts_per_1k_chars", 0.3)),
            asr_per_second=float(price.get("asr_per_second", 0.00022)),
            quota_per_yuan=float(price.get("quota_per_yuan", 1000.0)),
        ),
        kinds=tuple(str(k) for k in (raw.get("kinds") or KINDS) if str(k) in KINDS),
        paths={str(k): str(v) for k, v in (raw.get("paths") or {}).items()
               if str(k) in KINDS and str(v).startswith("/")},
    )


def save(path: Path, cfg: ToolsConfig) -> None:
    write_json_atomic(Path(path), {
        "enabled": cfg.enabled,
        "base_url": cfg.base_url,
        "api_key": cfg.api_key,
        "timeout": cfg.timeout,
        "kinds": list(cfg.kinds),
        "paths": dict(cfg.paths),
        "pricing": {
            "ocr_per_page": cfg.pricing.ocr_per_page,
            "tts_per_1k_chars": cfg.pricing.tts_per_1k_chars,
            "asr_per_second": cfg.pricing.asr_per_second,
            "quota_per_yuan": cfg.pricing.quota_per_yuan,
        },
    })


def public(cfg: ToolsConfig) -> dict[str, Any]:
    """管理面回读：不回显上游密钥。"""
    return {
        "enabled": cfg.enabled,
        "base_url": cfg.base_url,
        "has_api_key": bool(cfg.api_key),
        "timeout": cfg.timeout,
        "kinds": list(cfg.kinds),
        "paths": dict(cfg.paths),
        "pricing": {
            "ocr_per_page": cfg.pricing.ocr_per_page,
            "tts_per_1k_chars": cfg.pricing.tts_per_1k_chars,
            "asr_per_second": cfg.pricing.asr_per_second,
            "quota_per_yuan": cfg.pricing.quota_per_yuan,
        },
    }


# 上游有两种形态，都能配：
#   * DeepSeek 原生：/v1/tools/{ocr,tts,asr}
#   * new-api / OpenAI 兼容：/v1/audio/{transcriptions,speech}
# 后者是国内中转站把 ASR/TTS 当"模型"卖时的普遍形态（模型名如 deepseek-asr）。
DEFAULT_PATHS = {
    "ocr": "/v1/tools/ocr",
    "tts": "/v1/tools/tts",
    "asr": "/v1/tools/asr",
    "files": "/files",
}
OPENAI_AUDIO_PATHS = {
    "tts": "/v1/audio/speech",
    "asr": "/v1/audio/transcriptions",
    "files": "/files",
    "ocr": "/v1/tools/ocr",
}


def upstream_path(kind: str, cfg: "ToolsConfig | None" = None) -> str:
    if cfg is not None and kind in cfg.paths:
        return cfg.paths[kind]
    return DEFAULT_PATHS[kind]


def tts_chars(payload: dict[str, Any]) -> int:
    """TTS 按"计费字符"算：汉字 2、其他 1（与上游口径一致）。

    两个字段都要认：DeepSeek 原生用 `text`，OpenAI `/audio/speech` 用 `input`。
    只认 `text` 会让走 OpenAI 形态的请求计费为 0——一句话不扣钱，
    而且不报错，账单上完全看不出来。
    """
    text = payload.get("text")
    if not isinstance(text, str) or not text:
        text = payload.get("input")
    if not isinstance(text, str):
        text = ""
    return sum(2 if "\u4e00" <= ch <= "\u9fff" else 1 for ch in text)


def units_for(kind: str, request_body: dict[str, Any] | None, response: dict[str, Any] | None) -> tuple[str, float]:
    """从请求/响应里取计费单位。取不到就给 0——**不猜**。

    猜错的代价是账单对不上，比少收一次更难查。
    """
    if kind == "ocr":
        pages = (response or {}).get("page_count")
        return ("page", float(pages)) if isinstance(pages, (int, float)) else ("page", 0.0)
    if kind == "tts":
        return ("char", float(tts_chars(request_body or {})))
    if kind == "asr":
        body = response or {}
        ms = body.get("duration_ms")
        if isinstance(ms, (int, float)) and ms > 0:
            return ("second", round(float(ms) / 1000.0, 2))
        seconds = body.get("duration")
        if isinstance(seconds, (int, float)) and seconds > 0:
            return ("second", round(float(seconds), 2))
        # new-api 把音频折成 token 上报（模型型 ASR）。这时按它的口径走：
        # 1 token = 1 额度单位，与对话链路一致，账单能直接相加。
        usage = body.get("usage") or {}
        total = usage.get("total_tokens")
        if isinstance(total, (int, float)) and total > 0:
            return ("token", float(total))
        return ("second", 0.0)
    return ("request", 0.0)


def cost_yuan(kind: str, units: float, pricing: ToolPricing) -> money.Decimal:
    """按原生单位算成本（Decimal，9 位小数）。

    浮点累加几千次会差出可观测的量，而单价小到 0.0015 元/页时，
    6 位小数已经不足以精确到"单个字符"。
    """
    u = money.d(units)
    if kind == "ocr":
        return money.q9(u * money.d(pricing.ocr_per_page))
    if kind == "tts":
        return money.q9(u / money.d(1000) * money.d(pricing.tts_per_1k_chars))
    if kind == "asr":
        return money.q9(u * money.d(pricing.asr_per_second))
    return money.ZERO


def quota_units(kind: str, units: float, pricing: ToolPricing,
                unit_kind: str = "") -> int:
    if unit_kind == "token":
        # 上游已按 token 计费：直接当额度单位扣，不再过一次金额换算
        return max(1, int(money.d(units).to_integral_value(rounding=money.ROUND_HALF_UP)))
    """折算成用户额度单位（整数，四舍五入，最少 1）。"""
    if units <= 0:
        return 0
    raw = cost_yuan(kind, units, pricing) * money.d(pricing.quota_per_yuan)
    return max(1, int(raw.to_integral_value(rounding=money.ROUND_HALF_UP)))


def record_fields(kind: str, unit_kind: str, units: float,
                  pricing: ToolPricing) -> dict[str, Any]:
    """写进 reqlog 的原生单位字段，供对账直接读取。

    金额同时给两种形态：
      * `cost_yuan`      —— 数值，便于聚合与画图；
      * `cost_yuan_str`  —— 固定 9 位小数的字符串，便于逐笔对账
        （JSON 浮点会把尾零吃掉，`0.004500000` 会变成 `0.0045`）。
    """
    if unit_kind == "token":
        # 1 token 折算成钱：额度单位 → 元（用 quota_per_yuan 反推）
        unit_price = money.d(1) / money.d(pricing.quota_per_yuan)
        return {
            "unit_kind": "token",
            "units": round(float(units), 3),
            "unit_price": money.num(unit_price),
            "unit_price_str": money.fmt9(unit_price),
            "cost_yuan": money.num(money.q9(money.d(units) * unit_price)),
            "cost_yuan_str": money.fmt9(money.d(units) * unit_price),
        }
    unit_price = {
        "page": money.d(pricing.ocr_per_page),
        "char": money.d(pricing.tts_per_1k_chars) / money.d(1000),
        "second": money.d(pricing.asr_per_second),
    }.get(unit_kind, money.ZERO)
    cost = cost_yuan(kind, units, pricing)
    return {
        "unit_kind": unit_kind,
        "units": round(float(units), 3),
        "unit_price": money.num(unit_price),
        "unit_price_str": money.fmt9(unit_price),
        "cost_yuan": money.num(cost),
        "cost_yuan_str": money.fmt9(cost),
    }


def now() -> float:
    return time.time()
