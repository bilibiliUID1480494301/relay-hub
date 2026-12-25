"""上游号池：Key 存储、候选排序、熔断冷却、用量记账。

与 `service.py` 里的 `ChannelPool` 的区别：那个只是轮询索引 + 失败计数的演示骨架，
渠道是写死的假对象；这里的 Key 是真能发上游请求的，且带熔断与用量。

安全边界（刻意为之，别误解）：
  * 本文件只解决「多个上游 Key 怎么轮、坏了怎么切、用了多少」。
  * 上游 Key 目前以明文存 JSON（与不少客户端把 apiKey 明文写进本地配置文件同级），
    磁盘加密属于后续「加密套件」那一步，不在这里假装做了。
  * **下游凭证（发给客户端的 per-device token）不在本文件**，那是另一层，
    轮换语义完全不同（下游轮换必须重推配置，客户端不会自己发现）。
"""

from __future__ import annotations

import json
import math
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import money
from . import secretbox
from typing import Callable, Sequence

PROTOCOL_ANTHROPIC = "anthropic-messages"
PROTOCOL_OPENAI_CHAT = "openai-chat"
# 公开 Gemini API（API Key）：v1beta generateContent / streamGenerateContent
PROTOCOL_GEMINI_API = "gemini-api"
# 站间直通：不翻译，按下游路径原样转发给配对站点。
# 与其它协议的区别只在「发什么」：别的协议发翻译后的 IR，这个发原始字节。
PROTOCOL_PASSTHROUGH = "relayhub-passthrough"
# 原生 Responses 通道：报文原样转发，只旁路解析 usage 计费。
# 它**只接 /v1/responses**，绝不能参与普通 chat/messages 选路。
PROTOCOL_OPENAI_RESPONSES = "openai-responses"
# 图像生成端点（OpenAI Images API：POST /v1/images/generations）。
# 作为「按模型的附加协议」挂在图像模型上（模型级 model_protocols），
# 不参与 chat/messages 选路：只有 /v1/images/generations 入口会按它筛渠道。
PROTOCOL_IMAGES = "openai-images"
SUPPORTED_PROTOCOLS = (PROTOCOL_ANTHROPIC, PROTOCOL_OPENAI_CHAT,
                       PROTOCOL_GEMINI_API, PROTOCOL_PASSTHROUGH,
                       PROTOCOL_OPENAI_RESPONSES, PROTOCOL_IMAGES)


def key_speaks(key: object, protocol: str) -> bool:
    """渠道能不能直接说 protocol 这门方言。

    getattr 兜底：router 的候选可能来自测试替身/旧版本反序列化，
    没有 protocols 字段时按「只说主协议」处理。
    """
    if protocol == getattr(key, "protocol", ""):
        return True
    return protocol in tuple(getattr(key, "protocols", ()) or ())


def key_speaks_model(key: object, protocol: str, model: str | None = None) -> bool:
    """按模型判断渠道是否支持 protocol。

    同一个 new-api 上游里各模型的协议面并不一样（如 OCR/TTS 只收 openai，
    GPT/Gemini 同时收 anthropic / gemini / openai-response）。`model_protocols`
    声明了模型级附加协议后，按模型查表；没配模型级表（或旧序列化对象）
    回落渠道级 `protocols`。配了表但模型没登记的按「只说主协议」处理——
    宁可回落翻译，也不要把不支持方言的模型打到原生端点。
    """
    if protocol == getattr(key, "protocol", ""):
        return True
    table = getattr(key, "model_protocols", None) or {}
    if table:
        name = str(model or "").strip()
        if not name or name not in table:
            return False
        return protocol in tuple(table.get(name) or ())
    return protocol in tuple(getattr(key, "protocols", ()) or ())

# 鉴权头模式：auto=按协议默认（anthropic→x-api-key，openai→Bearer）；
# bearer=强制 Authorization: Bearer（部分上游要求 Bearer 而不是 x-api-key）。
AUTH_MODE_AUTO = "auto"
AUTH_MODE_BEARER = "bearer"
AUTH_MODES = (AUTH_MODE_AUTO, AUTH_MODE_BEARER)

STRATEGY_ROUND_ROBIN = "round_robin"
STRATEGY_LEAST_FAILURES = "least_failures"
# credit 感知调度：额度多的账号优先
STRATEGY_MOST_CREDITS = "most_credits"
STRATEGIES = (STRATEGY_ROUND_ROBIN, STRATEGY_LEAST_FAILURES, STRATEGY_MOST_CREDITS)

# ---------------------------------------------------------------- 分级冷却
# 四档 cooldown 状态机（plan 12h / soft 60s / err 10m / disable 人工）。
# 四个档位要分开，因为它们的恢复路径完全不同：
# plan 等次日额度刷新、soft 等一分钟、err 等十分钟、disable 必须人工处理
# （重新登录/换 token 后 `pool enable`）。把「限流」和「额度耗尽」显示成同一种
# 冷却，会让人对着前者的倒计时白等一小时。

TIER_PLAN = "plan"  # 额度/套餐耗尽（配额码/余额文案）→ 默认 12h
TIER_SOFT = "soft"  # 429 限流 → 默认 60s
TIER_ERR = "err"  # 5xx / 连不上 / 超时 → 默认 10m
TIER_DISABLE = "disable"  # 401/403 鉴权失效 → 立即禁用，人工 `pool enable` 才恢复

DEFAULT_TIER_DURATIONS = {TIER_PLAN: 43200.0, TIER_SOFT: 60.0, TIER_ERR: 600.0}

# 判定「额度耗尽」的响应文案标记（含实测配额码 1005）
_QUOTA_MARKERS = ("1005", "credit", "quota", "insufficient", "balance", "额度", "配额", "余额")


def classify_failure(status: int, message: str) -> str | None:
    """把上游失败归入冷却档位。返回 None 表示不该熔断（请求本身的问题）。"""
    if status in (401, 403):
        return TIER_DISABLE
    lowered = message.lower()
    if status == 429:
        # 429 有两种：限流和额度耗尽——后者必须落 plan 档（12h），否则额度
        # 耗尽的渠道每 60 秒白挨一枪（OpenAI 的 insufficient_quota、配额码
        # 1005、「余额不足」都会以 429 + 文案出现）。先判文案再回 soft。
        if any(marker in lowered for marker in _QUOTA_MARKERS):
            return TIER_PLAN
        return TIER_SOFT
    if status == 0 or status >= 500:
        return TIER_ERR
    # 其余 4xx 默认是请求写错了（400/404），不算渠道故障；
    # 但带额度语义的例外——那是账号的事，不是请求的事。
    if any(marker in lowered for marker in _QUOTA_MARKERS):
        return TIER_PLAN
    return None


# 默认熔断参数：连续失败 3 次才进入冷却（档位时长见 DEFAULT_TIER_DURATIONS）
DEFAULT_FAILURE_THRESHOLD = 3


class PoolError(RuntimeError):
    """号池配置或使用错误。"""


def is_self_reference(base_url: str, own_ports: Sequence[int] = (8799,)) -> bool:
    """判断 base_url 是否指向本网关自己（回环地址 + 自身端口）。

    防呆：把自己的公网/本地地址配成自己的上游。运行期还有内容指纹的
    LoopGuard 兜底，这里是配置期直接拒绝，错误更早更直白。
    """
    from urllib.parse import urlsplit

    parts = urlsplit(base_url.strip())
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    loopback = host in ("127.0.0.1", "localhost", "::1", "0.0.0.0")
    return loopback and port in own_ports


class _HealthProbeError:
    """健康探测失败的轻量错误壳。绕开 pool→upstream 的循环导入，
    只实现 report_failure 需要的最小接口（status / retryable / __str__）。"""

    status = 0
    retryable = True

    def __init__(self, message: str) -> None:
        self.message = message

    def __str__(self) -> str:
        return self.message


@dataclass
class Usage:
    requests: int = 0
    ok: int = 0
    failed: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    # 缓存命中记账（对标 new-api 的 cache accounting）
    cache_read: int = 0
    cache_creation: int = 0

    def merge(self, tokens_in: int, tokens_out: int) -> None:
        self.tokens_in += max(0, int(tokens_in))
        self.tokens_out += max(0, int(tokens_out))


def _clean_long_ctx_cost(raw: object) -> dict | None:
    """长上下文阶梯（成本侧）：{threshold, in_mult, out_mult}，整条请求重算。"""
    if not isinstance(raw, dict):
        return None
    try:
        threshold = int(raw.get("threshold") or 0)
        in_mult = float(raw.get("in_mult", 1.0) or 1.0)
        out_mult = float(raw.get("out_mult", 1.0) or 1.0)
    except (TypeError, ValueError):
        return None
    if threshold <= 0 or (in_mult <= 1.0 and out_mult <= 1.0):
        return None
    return {
        "threshold": threshold,
        "in_mult": max(1.0, in_mult),
        "out_mult": max(1.0, out_mult),
    }


def _clean_model_costs(raw: object) -> dict[str, dict]:
    """清洗渠道级按模型成本：正数单价 + 可选 per_call / 模型级长上下文阶梯。

    与用户侧 model_prices 同一套形状，但语义是**上游成本**，不是扣点。
    支持键：in / out / cache_read / cache_write（元/1k token，正数），
    per_call（元/次，按次模型），long_ctx（该模型专属的分档阈值与倍率）。
    """
    out: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return out
    for model, spec in raw.items():
        name = str(model or "").strip()
        if not name or not isinstance(spec, dict):
            continue
        cleaned: dict = {}
        for key in ("in", "out", "cache_read", "cache_write", "per_call"):
            try:
                value = float(spec.get(key) or 0.0)
            except (TypeError, ValueError):
                continue
            if value > 0:
                cleaned[key] = value
        long_ctx = _clean_long_ctx_cost(spec.get("long_ctx"))
        if long_ctx:
            cleaned["long_ctx"] = long_ctx
        # 模型级峰谷（同一渠道里只有部分模型分时，如 DeepSeek 在混合 key 里）
        peak = spec.get("peak")
        if isinstance(peak, dict):
            try:
                hours = sorted({int(h) for h in (peak.get("hours") or []) if 0 <= int(h) <= 23})
                days = sorted({int(d) for d in (peak.get("days") or []) if 1 <= int(d) <= 7})
                mult = float(peak.get("multiplier") or 1.0)
            except (TypeError, ValueError):
                hours, days, mult = [], [], 1.0
            if hours and mult > 1.0:
                cleaned["peak"] = {"hours": hours, "days": days, "multiplier": mult}
        if "in" in cleaned or "out" in cleaned or "cache_read" in cleaned \
                or "cache_write" in cleaned or "per_call" in cleaned:
            out[name] = cleaned
    return out


@dataclass
class UpstreamKey:
    key_id: str
    label: str
    base_url: str
    api_key: str
    protocol: str = PROTOCOL_ANTHROPIC
    # 附加协议：该上游除主协议外还能直接说的「方言」。
    # 场景：new-api / 聚合站同时收 /v1/messages 与 /v1/chat/completions，
    # 声明后路由把它当两种协议的候选（embeddings 可用性、设备协议偏好
    # 都按 speaks() 判定）。**只影响选路偏好，不改变出站翻译**——出站
    # 报文仍按主协议构造，翻译管线不动。空 = 只会说主协议。
    protocols: tuple[str, ...] = ()
    # 按模型的附加协议（只列主协议外的）：{"model": ["anthropic-messages", ...]}。
    # 同一渠道里各模型上游支持面不同（OCR/TTS 只收 openai，GPT/Gemini 多协议），
    # 有这张表时按模型判定；未登记模型按「只说主协议」处理。
    model_protocols: dict[str, tuple[str, ...]] = field(default_factory=dict)
    models: tuple[str, ...] = ()
    model_windows: dict[str, int] = field(default_factory=dict)
    # 模型映射（对标 new-api channel model_mapping）：对外名 → 上游真名。
    # 有映射时客户端只见对外名（干净名），请求进渠前改写成上游名；
    # 无映射时对外名 = models 里的名字。
    model_mapping: dict[str, str] = field(default_factory=dict)
    # 该渠道的上游缓存命中折价比例。缺省 0.1；OpenAI 系渠道应设 0.5。
    cache_read_ratio: float = 0.1
    # 该渠道缓存命中的绝对单价（每 1000 token）。None = 用比例折算。
    cache_read_price_per_1k: float | None = None
    # 该渠道缓存写入的绝对单价（每 1000 token）。None = 不额外收费。
    cache_write_price_per_1k: float | None = None
    # 调度优先级（对标 new-api channel priority）：数值越大越优先。
    # 同优先级内按策略（round_robin 等）分配；高优先级全部冷却/失败后
    # 才落到低优先级——「主/备」语义。
    priority: int = 0
    weight: int = 1
    # 渠道路由组（new-api channel group 语义）：free/paid/stable…自定义。
    # 同一模型出现在多个组时各组独立调度，**绝不跨组自动 failover**——
    # 「免费上游挂了自动切付费」这种归一化是事故不是容错。
    group: str = "default"
    # 成本核算（对标 new-api 的渠道倍率）：上游真实单价（每 1k tokens）与成本
    # 倍率。两个价全 0 = 成本未知（报表按 0，但语义是「没配价」不是「免费」）；
    # 免费上游显式 cost_multiplier=0.0。
    cost_multiplier: float = 1.0
    # 上游分时：peak_hours 是「贵价小时」集合（本地时区 0-23），峰时单价 × peak_multiplier。
    # 与用户侧 cost_of 的语义一致：标价按空闲价填，峰时再乘。默认不启用（倍率 1.0）。
    peak_hours: list[int] = field(default_factory=list)
    peak_multiplier: float = 1.0
    # 峰时只在这些星期生效（1=周一 … 7=周日）。空 = 每天生效（旧行为）。
    # 厂商的峰谷几乎都是「仅工作日」：DeepSeek 是周一至周五，忽略这一维会让
    # 周末按峰价记，成本直接翻倍。
    peak_days: list[int] = field(default_factory=list)
    # 峰谷判定时区（如 "Asia/Shanghai"）。空 = 用进程本地时区（旧行为）；
    # 容器里进程常是 UTC，跨时区厂商的峰谷会整体偏 8 小时，务必显式配。
    peak_timezone: str = ""
    # 长上下文分档：输入 token 达到阈值后，整条请求按更高单价重算（OpenAI >272K 是
    # 输入 2×/输出 1.5×，Gemini >200K 是整体翻倍，xAI >200K 是 2×）。阈值 0 = 不分档。
    long_context_threshold: int = 0
    long_ctx_in_multiplier: float = 1.0
    long_ctx_out_multiplier: float = 1.0
    # 按模型的上游成本（每 1k token）：{"gpt-6.3-astra": {"in": 8.0, "out": 40.0}}。
    # 一个渠道常常同时供贵模型和便宜模型，只有一个价会让成本报表错得离谱。
    # 未命中的模型回落下面的渠道级单价。
    model_prices: dict[str, dict[str, float]] = field(default_factory=dict)
    price_in_per_1k: float = 0.0
    price_out_per_1k: float = 0.0
    # 缓存命中输入的单价（每 1k token）。0 = 未配置，按输入价算（保守，不低估）。
    price_cache_read_per_1k: float = 0.0
    # 模型/厂商图标：URL 或 data URI（管理面显示用，不参与调用）。
    icon: str = ""
    # 上游自己的价格接口（可选）。约定返回已换算好的「每 1k token」数字——
    # 各家格式不同，换算属于适配器的事，网关不猜。
    price_source: str = ""
    enabled: bool = True
    note: str = ""
    auth_mode: str = AUTH_MODE_AUTO
    # 额外请求头（如部分上游需要的 anthropic-beta）。
    # dict 以 JSON 形式随号池落盘，出站时原样合并进请求头。
    extra_headers: dict[str, str] = field(default_factory=dict)
    # Claude Code 指纹中继：部分官方订阅号池上游只放行 Claude Code 客户端
    # （校验 User-Agent=claude-cli/*、system 前缀与 metadata.user_id）。
    # 打开后出站请求自动补齐 system 前缀与合法 user_id（不改其它内容），
    # 配合 extra_headers 模拟 Claude Code 指纹；下游是否只放行 Claude Code
    # 由分组客户端策略（client_policies）控制。
    claude_code_relay: bool = False
    # 剩余额度（credit 感知调度用）。-1 = 未知：未知的不参与 most_credits 排序，
    # 也不要当成 0 展示——「没记录过」和「用光了」是两回事。
    credits: int = -1
    credits_updated_at: float = 0.0
    # 运行时状态（持久化，用于熔断与用量统计）
    cooldown_tier: str = ""  # 当前生效的冷却档位；"" = 未在冷却
    consecutive_failures: int = 0
    disabled_until: float = 0.0
    last_error: str = ""
    usage: Usage = field(default_factory=Usage)

    def __post_init__(self) -> None:
        if self.protocol not in SUPPORTED_PROTOCOLS:
            raise PoolError(f"不支持的协议 {self.protocol}，可选 {SUPPORTED_PROTOCOLS}")
        bad = [p for p in self.protocols if p not in SUPPORTED_PROTOCOLS]
        if bad:
            raise PoolError(f"不支持的附加协议 {bad}，可选 {SUPPORTED_PROTOCOLS}")
        # 主协议不重复出现在附加里；保持声明顺序，去重（dict.fromkeys 保序）
        self.protocols = tuple(dict.fromkeys(
            p for p in self.protocols if p and p != self.protocol
        ))
        normalised_model_protocols: dict[str, tuple[str, ...]] = {}
        for model_name, plist in (self.model_protocols or {}).items():
            mname = str(model_name or "").strip()
            if not mname or not isinstance(plist, (list, tuple, set)):
                continue
            bad_model = [p for p in plist if p not in SUPPORTED_PROTOCOLS]
            if bad_model:
                raise PoolError(
                    f"模型 {mname} 的附加协议 {bad_model} 不支持，可选 {SUPPORTED_PROTOCOLS}"
                )
            extras = tuple(dict.fromkeys(
                str(p) for p in plist if p and p != self.protocol
            ))
            if extras:
                normalised_model_protocols[mname] = extras
        self.model_protocols = normalised_model_protocols
        if not self.base_url.strip():
            raise PoolError("base_url 不能为空")
        if self.weight < 1:
            raise PoolError("weight 必须 >= 1")

    def speaks(self, protocol: str) -> bool:
        """该渠道能不能直接说 protocol 这门方言（主协议或附加协议任一）。"""
        return protocol == self.protocol or protocol in self.protocols

    # -- 查询 ------------------------------------------------------------

    def public_models(self) -> tuple[str, ...]:
        """对外可见的模型名：有映射用映射键，否则就是 models 本身。"""
        if self.model_mapping:
            return tuple(self.model_mapping)
        return self.models

    def map_to_upstream(self, model: str) -> str:
        """对外名 → 上游真名。没配映射就原样透传。"""
        return self.model_mapping.get(model, model)

    def supports(self, model: str) -> bool:
        """models 为空表示该 Key 对全部模型开放；有映射时按对外名匹配。"""
        public = self.public_models()
        return not public or model in public

    def is_available(self, now: float) -> bool:
        return self.enabled and now >= self.disabled_until

    def cooling_down_for(self, now: float) -> float:
        return max(0.0, self.disabled_until - now)

    def long_context_multipliers(
        self, tokens_in: int, model: str | None = None,
    ) -> tuple[float, float]:
        """输入超过阈值时返回 (输入倍率, 输出倍率)，否则 (1, 1)。

        注意语义：厂商是**整条请求重算**（不只是超出部分），所以这里按总量乘。
        输入和输出分开给倍率，因为 OpenAI 是 2×/1.5×，不是统一倍数。

        优先用模型级 `model_prices[model]["long_ctx"]`（同一渠道里 GPT 要翻档、
        OCR/DeepSeek 不翻档）；没配模型级阶梯才用渠道级阈值。
        """
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        long_ctx = spec.get("long_ctx") if isinstance(spec, dict) else None
        if isinstance(long_ctx, dict):
            threshold = int(long_ctx.get("threshold") or 0)
            if threshold <= 0 or tokens_in < threshold:
                return 1.0, 1.0
            return (
                max(1.0, float(long_ctx.get("in_mult") or 1.0)),
                max(1.0, float(long_ctx.get("out_mult") or 1.0)),
            )
        if self.long_context_threshold <= 0 or tokens_in < self.long_context_threshold:
            return 1.0, 1.0
        return (
            max(1.0, float(self.long_ctx_in_multiplier or 1.0)),
            max(1.0, float(self.long_ctx_out_multiplier or 1.0)),
        )

    def peak_multiplier_at(self, ts: float | None = None, model: str | None = None) -> float:
        """按时间取峰时倍率。没配峰时、或 ts 缺失 → 1.0（不加价也不打折）。

        优先用模型级 `model_prices[model]["peak"]`（同一渠道里只有 DeepSeek 分时，
        GPT/OCR 不该跟着峰谷翻倍）；没配才用渠道级峰时字段。
        """
        hours = self.peak_hours
        days = self.peak_days
        mult = float(self.peak_multiplier)
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        peak = spec.get("peak") if isinstance(spec, dict) else None
        if isinstance(peak, dict) and peak.get("hours"):
            hours = list(peak.get("hours") or [])
            days = list(peak.get("days") or [])
            mult = float(peak.get("multiplier") or 1.0)
        if not hours or mult <= 1.0 or ts is None:
            return 1.0
        local = time.localtime(ts)
        hour: int = local.tm_hour
        wday: int = local.tm_wday
        if self.peak_timezone:
            try:
                from datetime import datetime
                from zoneinfo import ZoneInfo

                stamp = datetime.fromtimestamp(ts, ZoneInfo(self.peak_timezone))
                hour, wday = stamp.hour, stamp.weekday()
            except Exception:  # noqa: BLE001 - 时区名写错不该让成本记账 500
                pass
        if hour not in set(hours):
            return 1.0
        if days and (wday + 1) not in set(days):
            return 1.0   # 周末/非指定星期：按谷价
        return mult

    def _model_prices(self, model: str | None) -> tuple[float, float, float]:
        """取 (输入价, 输出价, 缓存读价)：模型级优先，否则渠道级。"""
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        if not spec:
            return (self.price_in_per_1k, self.price_out_per_1k,
                    self.price_cache_read_per_1k)
        return (float(spec.get("in", self.price_in_per_1k)),
                float(spec.get("out", self.price_out_per_1k)),
                float(spec.get("cache_read", self.price_cache_read_per_1k) or 0.0))

    def upstream_cost(
        self,
        tokens_in: int,
        tokens_out: int,
        ts: float | None = None,
        cache_read: int = 0,
        model: str | None = None,
    ) -> int:
        """本次转发在上游的成本估计（点，向上取整）。

        成本 = (in/1000*price_in + out/1000*price_out) × cost_multiplier × 峰时倍率。
        单价未配置（两个价都 0）→ 0：语义是「没配价，算不出」，报表不要
        把它当成 0 成本利润。免费渠道（倍率 <=0）→ 恒 0。
        """
        if self.cost_multiplier <= 0:
            return 0
        price_in, price_out, price_cache = self._model_prices(model)
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        per_call = float(spec.get("per_call") or 0.0) if isinstance(spec, dict) else 0.0
        if not price_in and not price_out and not price_cache and per_call <= 0:
            return 0
        in_mult, out_mult = self.long_context_multipliers(tokens_in, model=model)
        # 缓存命中那部分输入按缓存价算（上游本来就收得少）；没配缓存价就按输入价，
        # 宁可高估也不低估——低估会让超卖预警提前失效。
        cached = max(0, min(int(cache_read or 0), int(tokens_in or 0)))
        fresh_in = max(0, int(tokens_in or 0) - cached)
        cache_price = price_cache or price_in
        base = (
            fresh_in / 1000.0 * price_in * in_mult
            + cached / 1000.0 * cache_price * in_mult
            + tokens_out / 1000.0 * price_out * out_mult
            + per_call
        )
        if base <= 0:
            return 0
        return max(1, math.ceil(
            base * self.cost_multiplier * self.peak_multiplier_at(ts, model=model)
        ))

    def upstream_cost_yuan(self, tokens_in: int, tokens_out: int,
                           ts: float | None = None, cache_read: int = 0,
                           model: str | None = None) -> "money.Decimal":
        """按牌价算出的成本（元），精确到 9 位小数。

        与 `cost()` 的区别：`cost()` 是**扣额度的整数单位**（向上取整，宁多勿少）；
        这里给的是**钱的原始值**，用于逐笔对账——取整之后就无法还原真实成本。
        """
        price_in, price_out, price_cache = self._model_prices(model)
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        per_call = float(spec.get("per_call") or 0.0) if isinstance(spec, dict) else 0.0
        if not price_in and not price_out and not price_cache and per_call <= 0:
            return money.ZERO
        in_mult, out_mult = self.long_context_multipliers(tokens_in, model=model)
        cached = max(0, min(int(cache_read or 0), int(tokens_in or 0)))
        fresh_in = max(0, int(tokens_in or 0) - cached)
        cache_price = price_cache or price_in
        base = (
            money.d(fresh_in) / money.d(1000) * money.d(price_in) * money.d(in_mult)
            + money.d(cached) / money.d(1000) * money.d(cache_price) * money.d(in_mult)
            + money.d(tokens_out) / money.d(1000) * money.d(price_out) * money.d(out_mult)
            + money.d(per_call)
        )
        return money.q9(
            base * money.d(self.cost_multiplier)
            * money.d(self.peak_multiplier_at(ts, model=model))
        )

    # -- 序列化 ----------------------------------------------------------

    def to_dict(self) -> dict:
        data = asdict(self)
        data["models"] = list(self.models)
        data["protocols"] = list(self.protocols)
        data["model_protocols"] = {
            m: list(plist) for m, plist in (self.model_protocols or {}).items()
        }
        return data

    @classmethod
    def from_dict(cls, raw: dict) -> "UpstreamKey":
        usage = raw.get("usage") or {}
        return cls(
            key_id=str(raw.get("key_id") or uuid.uuid4()),
            label=str(raw.get("label") or raw.get("key_id") or "unnamed"),
            base_url=str(raw["base_url"]),
            api_key=str(raw.get("api_key", "")),
            protocol=str(raw.get("protocol", PROTOCOL_ANTHROPIC)),
            protocols=tuple(str(p) for p in (raw.get("protocols") or ())),
            model_protocols={
                str(m): tuple(str(p) for p in (plist or ()))
                for m, plist in (raw.get("model_protocols") or {}).items()
                if isinstance(plist, (list, tuple))
            },
            models=tuple(raw.get("models") or ()),
            model_mapping={
                str(k): str(v) for k, v in (raw.get("model_mapping") or {}).items()
            },
            priority=int(raw.get("priority", 0) or 0),
            model_windows={
                str(k): int(v) for k, v in (raw.get("model_windows") or {}).items()
            },
            weight=int(raw.get("weight", 1)),
            group=str(raw.get("group") or "default"),
            cost_multiplier=float(raw.get("cost_multiplier", 1.0) or 0.0),
            peak_hours=[int(h) for h in (raw.get("peak_hours") or []) if 0 <= int(h) <= 23],
            peak_multiplier=float(raw.get("peak_multiplier", 1.0) or 1.0),
            peak_days=[int(d) for d in (raw.get("peak_days") or []) if 1 <= int(d) <= 7],
            peak_timezone=str(raw.get("peak_timezone") or ""),
            long_context_threshold=int(raw.get("long_context_threshold", 0) or 0),
            long_ctx_in_multiplier=float(raw.get("long_ctx_in_multiplier", 1.0) or 1.0),
            long_ctx_out_multiplier=float(raw.get("long_ctx_out_multiplier", 1.0) or 1.0),
            model_prices=_clean_model_costs(raw.get("model_prices")),
            price_in_per_1k=float(raw.get("price_in_per_1k", 0.0) or 0.0),
            price_out_per_1k=float(raw.get("price_out_per_1k", 0.0) or 0.0),
            price_cache_read_per_1k=float(raw.get("price_cache_read_per_1k", 0.0) or 0.0),
            price_source=str(raw.get("price_source") or ""),
            icon=str(raw.get("icon") or ""),
            enabled=bool(raw.get("enabled", True)),
            note=str(raw.get("note", "")),
            auth_mode=str(raw.get("auth_mode") or AUTH_MODE_AUTO),
            extra_headers={
                str(k): str(v) for k, v in (raw.get("extra_headers") or {}).items()
            },
            claude_code_relay=bool(raw.get("claude_code_relay", False)),
            credits=int(raw.get("credits", -1)),
            credits_updated_at=float(raw.get("credits_updated_at", 0.0) or 0.0),
            cooldown_tier=str(raw.get("cooldown_tier", "")),
            consecutive_failures=int(raw.get("consecutive_failures", 0)),
            disabled_until=float(raw.get("disabled_until", 0.0) or 0.0),
            last_error=str(raw.get("last_error", "")),
            usage=Usage(
                requests=int(usage.get("requests", 0)),
                ok=int(usage.get("ok", 0)),
                failed=int(usage.get("failed", 0)),
                tokens_in=int(usage.get("tokens_in", 0)),
                tokens_out=int(usage.get("tokens_out", 0)),
            ),
        )


class KeyPool:
    """一组上游 Key。候选排序 + 熔断 + 用量记账。

    clock 可注入，便于测试冷却窗口而不真的 sleep。
    """

    def __init__(
        self,
        keys: Sequence[UpstreamKey],
        *,
        strategy: str = STRATEGY_ROUND_ROBIN,
        failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
        cooldown_tiers: dict[str, float] | None = None,
        retries: int = 1,
        config_epoch: int = 0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if strategy not in STRATEGIES:
            raise PoolError(f"不支持的策略 {strategy}，可选 {STRATEGIES}")
        if retries < 1:
            raise PoolError("retries 必须 >= 1（每个渠道的尝试次数）")
        tiers = dict(DEFAULT_TIER_DURATIONS)
        for name, seconds in (cooldown_tiers or {}).items():
            if name not in tiers:
                raise PoolError(f"未知冷却档位 {name}，可选 {sorted(tiers)}")
            tiers[name] = float(seconds)
        self.keys: list[UpstreamKey] = list(keys)
        self.strategy = strategy
        self.failure_threshold = failure_threshold
        self.cooldown_tiers = tiers
        self.retries = int(retries)
        # 配置级代数：enable/复位熔断这类「必须让运行中的网关看见」的操作自增它。
        # 冷却本身是运行时字段（指纹排除），但人工清除冷却必须能触发 reload——
        # 否则 CLI/管理面写文件清了冷却，serve 内存里还在冷。
        self.config_epoch = int(config_epoch)
        self._clock = clock
        self._cursor = 0

    # -- 存取 ------------------------------------------------------------

    def now(self) -> float:
        """号池自己的时钟（可注入，便于测试冷却窗口而不真的 sleep）。"""
        return self._clock()

    @classmethod
    def load(cls, path: Path, **kwargs: object) -> "KeyPool":
        if not Path(path).is_file():
            return cls([], **kwargs)  # type: ignore[arg-type]
        try:
            # 走 secretbox：历史明文（无 enc 字段）自动兼容，下次 save 升级为加密。
            # 带重试：Windows 上 os.replace 与读者 open 撞车会抛共享冲突，
            # 单次失败就返回空池会把「替换瞬间」变成一次假撕读。
            raw = None
            for attempt in range(4):
                raw = secretbox.unseal(Path(path))
                if raw is not None:
                    break
                time.sleep(0.002 * (attempt + 1))
            if raw is None:
                raise ValueError("unreadable")
        except (OSError, json.JSONDecodeError, ValueError):
            # 半截/被删的号池文件：返回空池而不是抛错。调用方（ReloadingRouter）已在
            # 指纹层判过「读不到 ≠ 配置变了」，这里的兜底是最后一道防线——
            # 宁可暂时无渠道（502），也不能把并发请求打成 500。
            return cls([], **kwargs)  # type: ignore[arg-type]
        keys = [UpstreamKey.from_dict(item) for item in raw.get("keys", [])]
        merged = {
            "strategy": raw.get("strategy", STRATEGY_ROUND_ROBIN),
            "failure_threshold": raw.get("failure_threshold", DEFAULT_FAILURE_THRESHOLD),
            "cooldown_tiers": raw.get("cooldown_tiers") or {},
            "retries": int(raw.get("retries", 1) or 1),
            "config_epoch": int(raw.get("config_epoch") or 0),
        }
        merged.update(kwargs)  # 显式传参优先
        return cls(keys, **merged)  # type: ignore[arg-type]

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schemaVersion": 1,
            "strategy": self.strategy,
            "failure_threshold": self.failure_threshold,
            "cooldown_tiers": self.cooldown_tiers,
            "retries": self.retries,
            "config_epoch": self.config_epoch,
            "keys": [key.to_dict() for key in self.keys],
        }
        secretbox.seal(payload, path=path)

    # -- 增删改 ----------------------------------------------------------

    def get(self, key_id: str) -> UpstreamKey | None:
        for key in self.keys:
            if key.key_id == key_id:
                return key
        return None

    def find_by_label(self, label: str) -> UpstreamKey | None:
        for key in self.keys:
            if key.label == label:
                return key
        return None

    def add(self, key: UpstreamKey) -> UpstreamKey:
        if self.get(key.key_id) or self.find_by_label(key.label):
            raise PoolError(f"key_id 或 label 已存在：{key.key_id} / {key.label}")
        self.keys.append(key)
        return key

    def remove(self, identifier: str) -> bool:
        for index, key in enumerate(self.keys):
            if key.key_id == identifier or key.label == identifier:
                del self.keys[index]
                return True
        return False

    def set_enabled(self, identifier: str, enabled: bool) -> bool:
        key = self.get(identifier) or self.find_by_label(identifier)
        if key is None:
            return False
        key.enabled = enabled
        if enabled:
            # 人工启用要连冷却状态一起清：disable 档没有倒计时，
            # 不清的话 is_available 的判断会对不上人看到的「已启用」。
            key.consecutive_failures = 0
            key.disabled_until = 0.0
            key.cooldown_tier = ""
            # 人工清除冷却必须触发热加载（config_epoch 在指纹里），
            # 否则 serve 内存里还在冷，文件写了也白写。
            self.config_epoch += 1
        return True

    # -- 候选排序 --------------------------------------------------------

    def candidates(
        self, model: str, strategy: str | None = None, group: str | None = None
    ) -> list[UpstreamKey]:
        """返回可用候选。语义对标 new-api：
        先按 priority 从高到低分组（高优先级全灭才轮到低优先级），
        组内再按策略（round_robin / least_failures / most_credits）排序。
        """
        now = self._clock()
        usable = [k for k in self.keys
                  if k.supports(model) and k.is_available(now)
                  # 原生 Responses 通道只接 /v1/responses：混进普通选路会把
                  # chat 请求也丢给它，那边根本没有 /chat/completions 语义。
                  and getattr(k, "protocol", "") != PROTOCOL_OPENAI_RESPONSES]
        if group:
            # 组隔离：组内全灭就明说（503），不悄悄去别的组抓替身。
            usable = [k for k in usable if k.group == group]
        if not usable:
            return []
        chosen = strategy or self.strategy

        def order_group(group: list[UpstreamKey]) -> list[UpstreamKey]:
            if chosen == STRATEGY_LEAST_FAILURES:
                return sorted(
                    group,
                    key=lambda k: (
                        k.consecutive_failures,
                        k.usage.failed / max(1, k.usage.requests),
                        k.label,
                    ),
                )
            if chosen == STRATEGY_MOST_CREDITS:
                def credit_rank(key: UpstreamKey) -> tuple[int, int, int, str]:
                    if key.credits < 0:
                        return (1, 0, key.consecutive_failures, key.label)
                    return (0, -key.credits, key.consecutive_failures, key.label)

                return sorted(group, key=credit_rank)
            # round_robin：全局游标在组内旋转
            start = self._cursor % len(group)
            self._cursor = (self._cursor + 1) % len(group)
            return group[start:] + group[:start]

        priorities = sorted({k.priority for k in usable}, reverse=True)
        ordered: list[UpstreamKey] = []
        for rank in priorities:
            group = [k for k in usable if k.priority == rank]
            if len(group) == 1:
                ordered.append(group[0])
            else:
                ordered.extend(order_group(group))
        return ordered

    def groups(self) -> list[str]:
        """启用中的 Key 覆盖的渠道组（排序去重）。"""
        return sorted({k.group for k in self.keys if k.enabled})

    def all_models(self, group: str | None = None) -> list[str]:
        """启用中的 Key 的模型并集（去重、保持顺序）。

        已禁用的 Key 不进清单：/v1/models 是给客户端拉模型用的，
        列出一个必然 503 的模型只会误导客户端。冷却中的 Key 仍算启用
        （冷却会恢复，不该让模型清单来回抖动）。
        """
        seen: list[str] = []
        for key in self.keys:
            if not key.enabled:
                continue
            if group and key.group != group:
                continue
            for model in key.public_models():
                if model not in seen:
                    seen.append(model)
        return seen

    def model_windows(self) -> dict[str, int]:
        """合并各 Key 声明的上下文长度，键为对外名（映射时翻回对外侧）。"""
        merged: dict[str, int] = {}
        for key in self.keys:
            if not key.enabled:
                continue
            reverse = {up: pub for pub, up in key.model_mapping.items()} if key.model_mapping else {}
            for model, window in key.model_windows.items():
                public = reverse.get(model, model)
                merged[public] = max(merged.get(public, 0), int(window))
        return merged

    # -- 健康探测（内置，对标外部 watchdog 的收编版） ----------------------

    def report_health(self, key: UpstreamKey, ok: bool) -> None:
        """TCP 层健康探测结果。

        失败：按通用错误计连败（trip=True）——连续超过阈值自然进入 err 冷却。
        成功：只清 err 档冷却（「机器又开机了」），**不碰 disable 档**——
        鉴权失效（403 配额耗尽/换 token）不该被一次 TCP 握手洗白。
        """
        if not ok:
            self.report_failure(key, _HealthProbeError("健康探测失败：上游端口不可达"), trip=True)
            return
        if key.cooldown_tier == TIER_ERR:
            key.consecutive_failures = 0
            key.disabled_until = 0.0
            key.cooldown_tier = ""
            key.last_error = ""

    # -- 反馈 ------------------------------------------------------------

    def report_success(
        self,
        key: UpstreamKey,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cache_read: int = 0,
        cache_creation: int = 0,
    ) -> None:
        key.consecutive_failures = 0
        key.disabled_until = 0.0
        key.cooldown_tier = ""
        key.last_error = ""
        key.usage.requests += 1
        key.usage.ok += 1
        key.usage.merge(tokens_in, tokens_out)
        key.usage.cache_read += max(0, int(cache_read))
        key.usage.cache_creation += max(0, int(cache_creation))

    def report_failure(self, key: UpstreamKey, error: object, *, trip: bool = True) -> None:
        key.usage.requests += 1
        key.usage.failed += 1
        key.last_error = str(error)[:400]
        if not trip:
            # 400/404 这类是「请求本身有问题」，不是渠道坏了，不该计入熔断
            return
        status = int(getattr(error, "status", 0) or 0)
        tier = classify_failure(status, str(error))
        if tier is None:
            # trip=True 但归不出档位（防御）：按通用错误处理，别让故障渠道装健康
            tier = TIER_ERR
        if tier == TIER_DISABLE:
            # 鉴权失效：没有「等一会儿就好」的恢复路径，立即禁用等人工处理
            # （重新登录/换 token 后 `pool enable`）。
            key.enabled = False
            key.cooldown_tier = TIER_DISABLE
            key.disabled_until = 0.0
            key.consecutive_failures = 0
            return
        # 时间档位仍受阈值门控：偶发一次 5xx 不该立刻冷却整个渠道
        key.consecutive_failures += 1
        if key.consecutive_failures >= self.failure_threshold:
            key.cooldown_tier = tier
            key.disabled_until = self._clock() + self.cooldown_tiers[tier]

    def totals(self) -> Usage:
        total = Usage()
        for key in self.keys:
            total.requests += key.usage.requests
            total.ok += key.usage.ok
            total.failed += key.usage.failed
            total.tokens_in += key.usage.tokens_in
            total.tokens_out += key.usage.tokens_out
            total.cache_read += key.usage.cache_read
            total.cache_creation += key.usage.cache_creation
        return total

    def stats(self) -> dict:
        now = self._clock()
        return {
            "strategy": self.strategy,
            "failure_threshold": self.failure_threshold,
            "cooldown_tiers": self.cooldown_tiers,
            "key_count": len(self.keys),
            "usable_count": len([k for k in self.keys if k.is_available(now)]),
            "keys": [
                {
                    "key_id": key.key_id,
                    "label": key.label,
                    "protocol": key.protocol,
                    "enabled": key.enabled,
                    "available": key.is_available(now),
                    "cooling_down_for": round(key.cooling_down_for(now), 1),
                    "cooldown_tier": key.cooldown_tier,
                    "credits": key.credits,
                    "credits_updated_at": key.credits_updated_at,
                    "models": list(key.models),
                    "consecutive_failures": key.consecutive_failures,
                    "last_error": key.last_error,
                    "usage": asdict(key.usage),
                }
                for key in self.keys
            ],
            "totals": asdict(self.totals()),
        }


def key_from_spec(raw: dict) -> UpstreamKey:
    """从 CLI/配置文件的一段 dict 造 Key；label 缺省时由 host + key 尾号生成。"""
    base_url = str(raw.get("base_url", "")).strip()
    if not base_url:
        raise PoolError("缺少 base_url")
    api_key = str(raw.get("api_key", ""))
    label = str(raw.get("label") or "").strip()
    if not label:
        host = base_url.split("//", 1)[-1].split("/", 1)[0]
        label = f"{host}#{api_key[-4:] if api_key else 'nokey'}"
    return UpstreamKey(
        key_id=str(raw.get("key_id") or uuid.uuid4()),
        label=label,
        base_url=base_url,
        api_key=api_key,
        protocol=str(raw.get("protocol", PROTOCOL_ANTHROPIC)),
        protocols=tuple(str(p) for p in (raw.get("protocols") or ())),
        models=tuple(raw.get("models") or ()),
        model_mapping=dict(raw.get("model_mapping") or {}),
        priority=int(raw.get("priority", 0) or 0),
        model_windows={str(k): int(v) for k, v in (raw.get("model_windows") or {}).items()},
        weight=int(raw.get("weight", 1)),
        credits=int(raw.get("credits", -1)),
        auth_mode=str(raw.get("auth_mode") or AUTH_MODE_AUTO),
        extra_headers={
            str(k): str(v) for k, v in (raw.get("extra_headers") or {}).items()
        },
        claude_code_relay=bool(raw.get("claude_code_relay", False)),
        note=str(raw.get("note", "")),
    )
