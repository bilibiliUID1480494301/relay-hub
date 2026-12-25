"""用户与计费（对标 new-api 的用户/额度/兑换码/计费规则，纯 stdlib 版）。

设计取舍（刻意的，与 new-api 的差异）：
  * **额度单位 = 点**。成本 = 输入/输出 tokens 按单价折点 × 用户分组倍率，
    向上取整。不做表达式定价——那是多租户商业化的复杂度，这里用不上。
  * **成功才扣费**。new-api 有「输入预消耗倍率」防刷；我们先不做预扣，
    因为 test 令牌不烧真钱、normal 令牌只发给自己人。被刷了再加预扣。
  * **密码 PBKDF2-HMAC-SHA256**（10 万轮），格式 `pbkdf2$iter$salt$hash`。
  * 用户与令牌的关系：DownstreamToken.user_id 关联（空 = 无主令牌，
    走旧的设备令牌逻辑，不参与计费）。
  * 兑换码一次性：核销后记录 used_by/used_at，不可复用。
  * 热加载指纹与 tokens.py 同源：排除运行时字段（quota 扣减会频繁写盘）。
"""

from __future__ import annotations

import hashlib
import json
import math

from . import timerules as timerules_module
import re
import secrets
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .atomicio import write_json_atomic

PBKDF2_ITERATIONS = 100_000
# 这些字段是运行时状态，不参与指纹（quota 每请求都可能变，指纹变了就是每请求重载）
_RUNTIME_ONLY_FIELDS = ("used",)

# 非 token 计价模型的合法单位：页 / 千字符 / 小时 / 秒。
# OCR 按页、TTS 按千字符、ASR 按小时——都不是 token，也不参与分时折扣。
UNIT_NAMES = ("page", "1k_chars", "hour", "second")


def _clean_long_ctx(raw: object) -> dict | None:
    """清洗长上下文阶梯：{threshold, in_mult, out_mult}，语义是「整条请求重算」。"""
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


# 分组客户端策略：目前只认 claude-code（该组仅限 Claude Code 客户端访问）。
CLIENT_POLICIES = ("claude-code",)


def _clean_client_policies(raw: object) -> dict[str, str]:
    """清洗分组客户端策略：{group: "claude-code"}，未知策略直接丢弃。"""
    out: dict[str, str] = {}
    if not isinstance(raw, dict):
        return out
    for group, policy in raw.items():
        name = str(group or "").strip()
        value = str(policy or "").strip().lower()
        if name and value in CLIENT_POLICIES:
            out[name] = value
    return out


def _clean_model_meta(raw: object) -> dict[str, dict]:
    """清洗模型文案/元信息：{model: {intro, vendor, tags}}。"""
    out: dict[str, dict] = {}
    if not isinstance(raw, dict):
        return out
    for name, meta in raw.items():
        model = str(name or "").strip()
        if not model or not isinstance(meta, dict):
            continue
        entry: dict = {}
        intro = str(meta.get("intro") or "").strip()
        if intro:
            entry["intro"] = intro[:600]
        vendor = str(meta.get("vendor") or "").strip()
        if vendor:
            entry["vendor"] = vendor[:60]
        tags = meta.get("tags")
        if isinstance(tags, (list, tuple)):
            clean = [str(t).strip()[:24] for t in tags if str(t).strip()]
            if clean:
                entry["tags"] = clean[:8]
        if entry:
            out[model] = entry
    return out


class UserError(RuntimeError):
    """用户系统的配置或使用错误。"""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, hash_hex = stored.split("$", 3)
        if scheme != "pbkdf2":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return secrets.compare_digest(digest.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


# 角色三档。**vip 不是"半个 admin"**：它只是额度与队列上的优待，
# 权限面与普通用户一致——把"多给资源"和"多给权力"分开，越权面才不会悄悄变大。
ROLES = ("user", "vip", "admin")
# 接入维度（与角色正交）：web = 用网页面板；api = 只走程序调用，不发面板会话。
# 两者可同属一个角色——"管理员又分 API 直连和其他"说的就是这个维度，不是第四种角色。
CHANNELS = ("web", "api")

# 权限矩阵：角色 × 能力。声明式放在一处，页面、API、插件都从这里取，
# 避免"某个端点忘了判角色"这类越权洞散落在各处 if 里。
CAPABILITIES: dict[str, frozenset[str]] = {
    "user": frozenset({"panel.view", "panel.key", "panel.redeem", "api.call"}),
    "vip": frozenset({
        "panel.view", "panel.key", "panel.redeem", "api.call",
        "queue.priority",           # 并发闸门里的 VIP 队
    }),
    "admin": frozenset({"*"}),
}


def normalize_role(value: object) -> str:
    """非法/缺失的 role 一律回落 user——**绝不回落 admin**。"""
    role = str(value or "").strip().lower()
    return role if role in ROLES else "user"


def normalize_channel(value: object) -> str:
    ch = str(value or "").strip().lower()
    return ch if ch in CHANNELS else "web"


def can(user: "User | str | None", capability: str) -> bool:
    """某个用户（或角色名）是否具备某项能力。

    channel=api 的用户没有面板能力：他们不该能登网页，但照样能调 API。
    """
    if user is None:
        return False
    if isinstance(user, str):
        role, channel = normalize_role(user), "web"
    else:
        role, channel = normalize_role(user.role), normalize_channel(user.channel)
        if not user.enabled:
            return False
    if role != "admin" and channel == "api" and capability.startswith("panel."):
        return False
    caps = CAPABILITIES.get(role, CAPABILITIES["user"])
    return "*" in caps or capability in caps


@dataclass
class User:
    user_id: str
    username: str
    password_hash: str
    role: str = "user"   # user | vip | admin
    # web = 可登面板；api = 只走程序调用（面板能力被 can() 挡掉）
    channel: str = "web"
    enabled: bool = True
    # 剩余额度（点=元，支持小数精确计费）。0 = 用尽；-1 = 不限量（管理员自己）
    quota: float = 0.0
    used: float = 0.0
    group: str = "default"
    # 联系与找回用；不做邮箱验证（自建站没有可信 SMTP 就不假装能验证）。
    email: str = ""
    note: str = ""
    # 管理面逐项授权（仅 role=admin 用）；owner 恒为全量
    scopes: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    # 外部用户库来源（空 = 本地账号）。影子账号的 password_hash 留空，
    # 本地密码永远验不过——登录必然走外部库，源那边改密码立即生效。
    extern_source: str = ""
    extern_uid: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, raw: dict) -> "User":
        return cls(
            user_id=str(raw.get("user_id") or uuid.uuid4()),
            username=str(raw.get("username") or ""),
            password_hash=str(raw.get("password_hash") or ""),
            role=normalize_role(raw.get("role")),
            channel=normalize_channel(raw.get("channel")),
            enabled=bool(raw.get("enabled", True)),
            quota=float(raw.get("quota", 0) or 0),
            scopes=[str(s) for s in (raw.get("scopes") or [])],
            used=float(raw.get("used", 0) or 0),
            group=str(raw.get("group") or "default"),
            email=str(raw.get("email") or ""),
            note=str(raw.get("note", "")),
            created_at=float(raw.get("created_at", 0.0) or 0.0),
            extern_source=str(raw.get("extern_source") or ""),
            extern_uid=str(raw.get("extern_uid") or ""),
        )


def _fingerprint(path: Path) -> str | None:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    blob = json.dumps(
        {k: v for k, v in raw.items() if k != "users"},
        sort_keys=True,
        ensure_ascii=False,
    )
    users = [
        {k: v for k, v in item.items() if k not in _RUNTIME_ONLY_FIELDS}
        for item in raw.get("users") or []
        if isinstance(item, dict)
    ]
    blob += json.dumps(users, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class UserPool:
    """一组用户 + 鉴权 + 计费规则。纯数据；热加载在 UserStore。"""

    def __init__(
        self,
        users: list[User] | None = None,
        *,
        allow_register: bool = False,
        default_quota: float = 1000.0,
        price_in_per_1k: float = 2.0,
        price_out_per_1k: float = 6.0,
        groups: dict[str, float] | None = None,
        peak_hours: list[int] | None = None,
        timezone: str = "Asia/Shanghai",
        per_call: float = 0.0,
        cache_read_ratio: float = 0.1,
        cache_read_price_per_1k: float | None = None,
        cache_write_price_per_1k: float | None = None,
        time_rules: list | None = None,
        peak_multiplier: float = 1.0,
        model_prices: dict[str, dict] | None = None,
        model_meta: dict[str, dict] | None = None,
        client_policies: dict[str, str] | None = None,
    ) -> None:
        self.users: list[User] = list(users or [])
        self.allow_register = bool(allow_register)
        self.default_quota = float(default_quota)
        self.price_in_per_1k = float(price_in_per_1k)
        self.price_out_per_1k = float(price_out_per_1k)
        self.groups: dict[str, float] = dict(groups or {"default": 1.0})
        # 分时计费：peak_hours = 峰时小时集合（0-23），峰时标价 × peak_multiplier，
        # 谷时恒 1.0（谷价就是标价）。空表或倍率 1 = 不启用。
        self.timezone = str(timezone or "Asia/Shanghai")
        self.per_call = max(0.0, float(per_call or 0.0))
        # 上游缓存命中的输入按这个比例计价（DeepSeek/Anthropic 实测约 1/10）
        self.cache_read_ratio = min(1.0, max(0.0, float(cache_read_ratio or 0.0)))
        # 缓存命中输入的**绝对单价**（每 1000 token）。给了它就不再用比例。
        # 缓存写入（创建）输入的绝对单价。None = 不额外收费（并入输入价）。
        self.cache_write_price_per_1k = (
            None if cache_write_price_per_1k is None else max(0.0, float(cache_write_price_per_1k))
        )
        self.cache_read_price_per_1k = (
            None if cache_read_price_per_1k is None else max(0.0, float(cache_read_price_per_1k))
        )
        # 原始配置留一份（管理面要回显），编译结果另存（匹配用）
        self.time_rules_raw = list(time_rules or [])
        self.time_rules = timerules_module.compile_rules(self.time_rules_raw)
        self.peak_hours: set[int] = {
            int(h) for h in (peak_hours or []) if 0 <= int(h) <= 23
        }
        self.peak_multiplier = float(peak_multiplier)
        # 按模型分别定价：{model: {"in": 元/千token, "out": 元/千token,
        #                          "cache_in": 可选缓存读单价, "per_call": 按次价,
        #                          "unit"/"unit_price"/"unit_tokens": 非 token 单位价,
        #                          "long_ctx": 长上下文阶梯}}。
        # 未命中的模型回退站点级 price_in/out_per_1k，保持向后兼容。
        self.model_prices = self._clean_model_prices(model_prices)
        # 模型文案/元信息（介绍、厂商标识）：只做展示，不参与计费。
        self.model_meta = _clean_model_meta(model_meta)
        # 分组客户端策略：{group: "claude-code"}（该组仅限 Claude Code 客户端）
        self.client_policies = _clean_client_policies(client_policies)

    @staticmethod
    def _clean_model_prices(raw: dict | None) -> dict[str, dict]:
        """清洗 model_prices：正数单价 + 可选单位/长上下文/不分时开关。

        条目形态分三类：
          * token 计价：{"in", "out", "cache_in"(可选), "per_call"(可选)}
          * 单位计价（OCR 按页 / TTS 按千字符 / ASR 按小时）：
            {"unit", "unit_price", "unit_tokens"(1 单位折算 token 数), "no_time"(默认 True)}
          * 长上下文阶梯（可与 token 计价叠加）：
            {"long_ctx": {"threshold": 272000, "in_mult": 2.0, "out_mult": 1.5}}
        """
        out: dict[str, dict] = {}
        if not isinstance(raw, dict):
            return out
        for name, spec in raw.items():
            model = str(name or "").strip()
            if not model or not isinstance(spec, dict):
                continue
            entry: dict = {}
            for key in ("in", "out", "cache_in", "per_call", "unit_price", "unit_tokens"):
                if spec.get(key) is None:
                    continue
                try:
                    value = float(spec[key])
                except (TypeError, ValueError):
                    continue
                if value >= 0:
                    entry[key] = value
            unit = str(spec.get("unit") or "").strip().lower()
            if unit and unit in UNIT_NAMES and entry.get("unit_price", 0) > 0 and entry.get("unit_tokens", 0) > 0:
                entry["unit"] = unit
                if "no_time" in spec:
                    entry["no_time"] = bool(spec["no_time"])
            else:
                # 不完整的单位配置宁可丢掉，也不要把半截配置当 token 价算
                entry.pop("unit_price", None)
                entry.pop("unit_tokens", None)
            long_ctx = _clean_long_ctx(spec.get("long_ctx"))
            if long_ctx:
                entry["long_ctx"] = long_ctx
            if "in" in entry or "out" in entry or "per_call" in entry or "unit" in entry:
                out[model] = entry
        return out

    def client_policy_for(self, group: str | None) -> str:
        """分组的客户端策略（没配返回空串）。"""
        return self.client_policies.get(str(group or "").strip(), "")

    def model_meta_for(self, model: str | None) -> dict:
        """模型文案/元信息（没配返回空 dict，调用方别当 None 用）。"""
        return dict(self.model_meta.get(str(model or "").strip()) or {})

    @classmethod
    def load(cls, path: Path) -> "UserPool":
        path = Path(path)
        if not path.is_file():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            [User.from_dict(item) for item in raw.get("users", [])],
            allow_register=bool(raw.get("allow_register", False)),
            default_quota=float(raw.get("default_quota", 1000) or 0),
            price_in_per_1k=float(raw.get("price_in_per_1k", 2.0) or 0.0),
            price_out_per_1k=float(raw.get("price_out_per_1k", 6.0) or 0.0),
            groups={str(k): float(v) for k, v in (raw.get("groups") or {"default": 1.0}).items()},
            peak_hours=[int(h) for h in (raw.get("peak_hours") or []) if 0 <= int(h) <= 23],
            timezone=str(raw.get("timezone") or "Asia/Shanghai"),
            per_call=float(raw.get("per_call") or 0.0),
            cache_read_ratio=(
                0.1 if raw.get("cache_read_ratio") is None else float(raw["cache_read_ratio"])
            ),
            cache_read_price_per_1k=raw.get("cache_read_price_per_1k"),
            cache_write_price_per_1k=raw.get("cache_write_price_per_1k"),
            time_rules=raw.get("time_rules") or [],
            peak_multiplier=float(raw.get("peak_multiplier", 1.0) or 1.0),
            model_prices=raw.get("model_prices"),
            model_meta=raw.get("model_meta"),
            client_policies=raw.get("client_policies"),
        )

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schemaVersion": 1,
            "allow_register": self.allow_register,
            "default_quota": self.default_quota,
            "price_in_per_1k": self.price_in_per_1k,
            "price_out_per_1k": self.price_out_per_1k,
            "groups": self.groups,
            "peak_hours": sorted(self.peak_hours),
            "peak_multiplier": self.peak_multiplier,
            # 计费规则必须整份落盘：旧版 save 漏了 time_rules/timezone 等字段，
            # 管理面一保存就把分时规则/时区/按次与缓存价静默清空。
            "timezone": self.timezone,
            "per_call": self.per_call,
            "cache_read_ratio": self.cache_read_ratio,
            "cache_read_price_per_1k": self.cache_read_price_per_1k,
            "cache_write_price_per_1k": self.cache_write_price_per_1k,
            "time_rules": self.time_rules_raw,
            "model_prices": self.model_prices,
            "model_meta": self.model_meta,
            "client_policies": self.client_policies,
            "users": [u.to_dict() for u in self.users],
        }
        write_json_atomic(path, payload)

    # -- 查询 ------------------------------------------------------------

    def get(self, user_id: str) -> User | None:
        return next((u for u in self.users if u.user_id == user_id), None)

    def find_by_name(self, username: str) -> User | None:
        return next((u for u in self.users if u.username == username), None)

    def find_extern(self, source_id: str, extern_uid: str) -> User | None:
        """by (源, 外部 ID) 找影子账号——外部库改名/改邮箱也不会重复建号。"""
        if not source_id or not extern_uid:
            return None
        return next(
            (
                u
                for u in self.users
                if u.extern_source == source_id and u.extern_uid == extern_uid
            ),
            None,
        )

    def multiplier_for(self, user: User) -> float:
        return self.groups.get(user.group, 1.0)
    def time_multiplier(self, ts: float | None = None, model: str | None = None) -> float:
        """分时倍率：峰时（local hour ∈ peak_hours）返回 peak_multiplier，谷时恒 1.0。

        `model` 传给规则表匹配按模型限定的规则（如只给 DeepSeek 的峰谷价）；
        规则不带 models 时行为与旧版一致。
        """
        # 规则表优先；没有规则才回落到旧的「峰时小时集合」
        if self.time_rules:
            return timerules_module.multiplier_for(self.time_rules, ts, self.timezone, model)
        if not self.peak_hours or self.peak_multiplier == 1.0:
            return 1.0
        # 按时区算峰谷：服务器常跑在 UTC，用本地时间会把峰谷整体错位
        moment = ts if ts is not None else time.time()
        try:
            from zoneinfo import ZoneInfo

            hour = time.localtime(moment).tm_hour if not self.timezone else (
                __import__("datetime").datetime.fromtimestamp(moment, ZoneInfo(self.timezone)).hour
            )
        except Exception:  # noqa: BLE001 - 时区名写错不该让计费 500
            hour = time.localtime(moment).tm_hour
        return self.peak_multiplier if hour in self.peak_hours else 1.0

    def cost_of(
        self,
        user: User,
        tokens_in: int,
        tokens_out: int,
        ts: float | None = None,
        cache_read: int = 0,
        channel_ratio: float | None = None,
        channel_cache_price: float | None = None,
        cache_write: int = 0,
        channel_cache_write_price: float | None = None,
        model: str | None = None,
        units: float | None = None,
    ) -> float:
        """按 tokens（或页/字符/小时等非 token 单位）折点 × 分组倍率 × 分时倍率，
        保留小数精确计费。额度 -1 不参与计费。

        `cache_read` 是命中上游缓存的输入 token：这部分按 `cache_read_ratio`
        计价——上游本来就收得少，不折价等于对用户多收钱。

        `model` 命中 model_prices 时按该模型单价计费；未命中或未提供则回退
        站点级单价，保持向后兼容。

        三种特殊形状（都在 spec 里声明，不写死模型名）：
          * `unit`（page / 1k_chars / hour / second）：按单位计价；`units` 给了
            就按它算，否则用 (in+out)/unit_tokens 从 token 用量折算。默认不分时
            （`no_time` 显式 false 才叠分时倍率）。
          * `long_ctx`：输入 token 达到 threshold 时**整条请求重算**——
            输入侧（含缓存读/缓存写）乘 in_mult，输出侧乘 out_mult。
          * `per_call`：按次固定价（可单独存在，也可叠加 token 费）。
        """
        if user.quota < 0:
            return 0
        # 模型级单价（命中即用，否则站点级）
        spec = self.model_prices.get(str(model or "").strip()) if model else None
        unit = str((spec or {}).get("unit") or "")
        unit_price = float((spec or {}).get("unit_price") or 0.0)
        unit_tokens = float((spec or {}).get("unit_tokens") or 0.0)
        if unit and unit_price > 0 and unit_tokens > 0:
            if units is None:
                units = (max(0, int(tokens_in or 0)) + max(0, int(tokens_out or 0))) / unit_tokens
            base = max(0.0, float(units)) * unit_price
            if base <= 0:
                return 0.0
            # 单位计费模型默认不分时：峰谷规则对按页/按字符没有意义
            tmult = 1.0 if spec.get("no_time", True) else self.time_multiplier(ts, model=model)
            value = base * self.multiplier_for(user) * tmult
            return round(max(value, 0.00000001), 8)
        per_call_only = bool(spec) and "per_call" in spec and "in" not in spec and "out" not in spec
        if spec:
            price_in = float(spec.get("in", 0.0 if per_call_only else self.price_in_per_1k))
            price_out = float(spec.get("out", 0.0 if per_call_only else self.price_out_per_1k))
        else:
            price_in = self.price_in_per_1k
            price_out = self.price_out_per_1k
        model_per_call = float(spec.get("per_call", 0.0) or 0.0) if spec else 0.0
        # 渠道自带折价比例时优先用它：OpenAI 系渠道是 0.5，不是 0.1
        ratio = self.cache_read_ratio if channel_ratio is None else min(
            1.0, max(0.0, float(channel_ratio))
        )
        cached = max(0, min(int(cache_read or 0), tokens_in))
        # 缓存读绝对价优先级：渠道 > 模型 cache_in > 站点 > 比例折算
        if per_call_only:
            cache_price: float | None = 0.0
        else:
            cache_price = channel_cache_price
            if cache_price is None and spec and "cache_in" in spec:
                cache_price = float(spec["cache_in"])
            if cache_price is None:
                cache_price = self.cache_read_price_per_1k
        write_price = 0.0 if per_call_only else channel_cache_write_price
        if write_price is None:
            write_price = self.cache_write_price_per_1k
        fresh_in = tokens_in - cached
        # 长上下文阶梯：越过阈值整条请求重算（输入侧/输出侧各自倍率）
        in_mult = out_mult = 1.0
        long_ctx = (spec or {}).get("long_ctx")
        if isinstance(long_ctx, dict) and int(long_ctx.get("threshold") or 0) > 0:
            if tokens_in >= int(long_ctx["threshold"]):
                in_mult = max(1.0, float(long_ctx.get("in_mult") or 1.0))
                out_mult = max(1.0, float(long_ctx.get("out_mult") or 1.0))
        base = (
            fresh_in / 1000.0 * price_in * in_mult
            + (cached / 1000.0 * cache_price * in_mult if cache_price is not None
               else cached / 1000.0 * price_in * ratio * in_mult)
            + (max(0, int(cache_write or 0)) / 1000.0 * write_price * in_mult
               if write_price is not None else 0.0)
            + tokens_out / 1000.0 * price_out * out_mult
            + self.per_call
            + model_per_call
        )
        if base <= 0:
            return 0.0
        # 小数精确计费：1 点 = 1 元，不再向上取整成整数。
        # 保留 8 位小数避免浮点尾差，极小正值兜底防止 0 成本薅羊毛。
        value = base * self.multiplier_for(user) * self.time_multiplier(ts, model=model)
        return round(max(value, 0.00000001), 8)

    def set_password(self, user_id: str, new_password: str) -> None:
        """改密码（调用方负责持锁与落盘）。与注册同一套强度门槛。"""
        if len(new_password) < 8:
            raise UserError("密码至少 8 位")
        for user in self.users:
            if user.user_id == user_id:
                user.password_hash = hash_password(new_password)
                return
        raise UserError("用户不存在")

    def set_email(self, user_id: str, email: str) -> None:
        """绑定/解绑邮箱（调用方持锁落盘）。只做格式与唯一性检查。"""
        addr = email.strip()
        if addr:
            if "@" not in addr or "." not in addr.split("@")[-1] or len(addr) > 120:
                raise UserError("邮箱格式不正确")
            for u in self.users:
                if u.email.lower() == addr.lower() and u.user_id != user_id:
                    raise UserError("该邮箱已被其他账号绑定")
        for u in self.users:
            if u.user_id == user_id:
                u.email = addr
                return
        raise UserError("用户不存在")

    # -- 增删改（调用方负责持锁与落盘） -----------------------------------

    def register(self, username: str, password: str, *, role: str = "user") -> User:
        """开放注册走这里（受 allow_register 门控的判断在调用方）。"""
        username = username.strip()
        if not 3 <= len(username) <= 32:
            raise UserError("用户名长度 3-32")
        if len(password) < 8:
            raise UserError("密码至少 8 位")
        if self.find_by_name(username):
            raise UserError(f"用户名已存在：{username}")
        user = User(
            user_id=str(uuid.uuid4()),
            username=username,
            password_hash=hash_password(password),
            role=role,
            quota=self.default_quota,
        )
        self.users.append(user)
        return user

    def verify(self, username: str, password: str) -> User | None:
        user = self.find_by_name(username.strip())
        if user is None or not user.enabled:
            return None
        if not verify_password(password, user.password_hash):
            return None
        return user

    def deduct(self, user_id: str, cost: float) -> bool:
        """直接扣减。额度 -1 = 不限量恒通过；余额不足返回 False（不透支）。"""
        user = self.get(user_id)
        if user is None:
            return False
        if user.quota < 0:
            user.used += max(0, cost)
            return True
        if user.quota < cost:
            return False
        user.quota -= cost
        user.used += cost
        return True

    def pre_consume(self, user_id: str, estimated: float) -> bool:
        """预扣（对标 new-api 的 input pre-consume）：relay 前先冻结节Estimated 点。

        防「发大 prompt 中途断开白嫖上游」——成功后由 settle 多退少补，
        失败全额退还。额度 -1 = 不限量，不参与预扣。
        """
        if estimated <= 0:
            return True
        user = self.get(user_id)
        if user is None or user.quota < 0:
            return True
        if user.quota < estimated:
            return False
        user.quota -= estimated
        user.used += estimated
        return True

    def settle(self, user_id: str, pre: float, actual: float) -> None:
        """结算：把预扣的 pre 调整为实际 actual（多退少补）。用户不存在则静默跳过。"""
        user = self.get(user_id)
        if user is None:
            return
        delta = max(0, pre) - max(0, actual)
        if user.quota >= 0:
            user.quota += delta
            user.used = max(0, user.used - delta)
        else:
            # 不限额度账号：预扣阶段直接 return True，used 没被加过，
            # 所以这里不能套 delta（会把 used 冲成 0），只能按实际累加。
            user.used += max(0, actual)


def clean_local_username(raw: str) -> str:
    """外部名字 → 合法本地用户名（3-32 字符，空白/控制字符换成连字符）。

    外部库的名字可能是邮箱、带空格、带 emoji——本地用户名只约束长度，
    但仍要挡掉控制字符（会破坏审计与面板排版）。
    """
    text = re.sub(r"[\s\x00-\x1f\x7f]+", "-", str(raw or "").strip()).strip("-")
    text = text[:32]
    if len(text) < 3:
        text = ("ext-" + text)[:32]
    return text or "ext-user"


def ensure_extern_user(
    pool: UserPool,
    *,
    source_id: str,
    source_label: str,
    extern_uid: str,
    name: str = "",
    group: str = "",
    quota: float | None = None,
    enabled: bool | None = None,
) -> tuple[User, bool]:
    """外部身份 → 本地影子账号（按「源 + 外部 ID」对齐，改名不重复建号）。

    返回 (user, 是否新建)。**密码哈希留空**：本地永远验不过，登录必然回到
    外部库——源那边改密码/停用立即生效，不需要再同步一遍。

    enabled=None = 不动本地启用状态（登录路径用：站长手工停用的影子账号
    不能被一次成功登录悄悄复活）；True/False 由 sync 明确指定。
    """
    user = pool.find_extern(source_id, extern_uid)
    created = False
    if user is None:
        base = clean_local_username(name or extern_uid)
        username = base
        if pool.find_by_name(username) is not None:
            username = f"{base}-{source_id}"[:32]
        suffix = 1
        while pool.find_by_name(username) is not None:
            suffix += 1
            username = f"{base}-{source_id}-{suffix}"[:32]
        user = User(
            user_id=str(uuid.uuid4()),
            username=username,
            password_hash="",
            role="user",
            quota=quota if quota is not None else pool.default_quota,
            group=group or "default",
            note=f"外部用户库：{source_label or source_id}",
            extern_source=source_id,
            extern_uid=extern_uid,
        )
        pool.users.append(user)
        created = True
    else:
        if group:
            user.group = group
        if quota is not None:
            # 约定：外部给的 quota = 剩余额度（点）；已用仍由本站记
            user.quota = quota
    if enabled is not None:
        user.enabled = bool(enabled)
    return user, created


class UserStore:
    """包住 UserPool：users.json 被外部改动（管理面加用户/发额度）就重载。

    与 TokenStore 同一套指纹+锁思路。deduct 在锁内改内存+落盘，
    多线程扣费不会超卖。"""
    _NO_USERS = object()

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._fingerprint = _fingerprint(self.path)
        self._pool = UserPool.load(self.path)

    @property
    def pool(self) -> UserPool:
        return self._current()

    def _current(self) -> UserPool:
        fingerprint = _fingerprint(self.path)
        if fingerprint != self._fingerprint:
            with self._lock:
                fingerprint = _fingerprint(self.path)
                if fingerprint != self._fingerprint:
                    self._pool = UserPool.load(self.path)
                    self._fingerprint = fingerprint
        return self._pool

    def mutate(self, change) -> None:
        """锁内改内存再落盘（change(pool) 可以抛 UserError，落盘前不生效）。"""
        with self._lock:
            change(self._pool)
            self._pool.save(self.path)

    def apply(self, change) -> Any:
        """同 mutate，但把 change 的返回值带出来。

        外部用户库的影子账号要拿到「刚刚 upsert 的那个 User」才发会话，
        分两步（mutate 完再 _current().find_by_name）会在两次调用之间被
        另一个线程改写，多设备同时首次登录就可能建出两个影子账号。
        """
        with self._lock:
            self._reload_locked()
            result = change(self._pool)
            self._pool.save(self.path)
            return result

    def _reload_locked(self) -> None:
        """锁内的指纹检查+重载（_current 的锁不可重入，这里手动展开——
        与 TokenStore.add 的处理同源，否则 register/deduct 里调用 _current 会自锁死）。"""
        fingerprint = _fingerprint(self.path)
        if fingerprint != self._fingerprint:
            self._pool = UserPool.load(self.path)
            self._fingerprint = fingerprint

    def register(self, username: str, password: str) -> User:
        with self._lock:
            self._reload_locked()
            pool = self._pool
            if not pool.allow_register:
                raise UserError("本站未开放注册")
            user = pool.register(username, password)
            pool.save(self.path)
            return user

    def verify(self, username: str, password: str) -> User | None:
        return self._current().verify(username, password)

    def deduct(self, user_id: str, cost: float) -> bool:
        if cost <= 0:
            return True
        with self._lock:
            self._reload_locked()
            ok = self._pool.deduct(user_id, cost)
            if ok:
                self._pool.save(self.path)
            return ok

    def pre_consume(self, user_id: str, estimated: float) -> bool:
        """预扣（锁内检查+扣+落盘）。失败（余额不足）返回 False。"""
        if estimated <= 0:
            return True
        with self._lock:
            self._reload_locked()
            ok = self._pool.pre_consume(user_id, estimated)
            if ok:
                self._pool.save(self.path)
            return ok

    def settle(self, user_id: str, pre: float, actual: float) -> None:
        """结算（锁内多退少补+落盘）。"""
        with self._lock:
            self._reload_locked()
            self._pool.settle(user_id, pre, actual)
            self._pool.save(self.path)


@dataclass
class RedeemCode:
    code: str
    credits: int
    created_at: float = field(default_factory=time.time)
    used_by: str = ""
    used_at: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict) -> "RedeemCode":
        return cls(
            code=str(raw.get("code") or ""),
            credits=int(raw.get("credits", 0) or 0),
            created_at=float(raw.get("created_at", 0.0) or 0.0),
            used_by=str(raw.get("used_by") or ""),
            used_at=float(raw.get("used_at", 0.0) or 0.0),
        )


class RedeemStore:
    """兑换码：一次性核销。codes.json 与 users.json 同目录。"""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> list[RedeemCode]:
        if not self.path.is_file():
            return []
        return [RedeemCode.from_dict(i) for i in json.loads(self.path.read_text(encoding="utf-8")).get("codes", [])]

    def _save(self, codes: list[RedeemCode]) -> None:
        write_json_atomic(
            self.path,
            {"schemaVersion": 1, "codes": [c.to_dict() for c in codes]},
        )

    def generate(self, count: int, credits: int, *, prefix: str = "rhx") -> list[RedeemCode]:
        with self._lock:
            codes = self._load()
            fresh = [
                RedeemCode(code=f"{prefix}-{secrets.token_hex(8)}", credits=max(1, int(credits)))
                for _ in range(max(1, min(count, 100)))
            ]
            codes.extend(fresh)
            self._save(codes)
            return fresh

    def destroy(self, codes: list[str], *, include_used: bool = False,
                all_unused: bool = False) -> dict[str, object]:
        """批量销毁。**已核销的码默认不动**——删掉它会抹掉"谁用掉的"这条证据。

        all_unused=True 时销毁所有未使用的码（等价于"清空库存"）。
        """
        targets = {c.strip() for c in codes if c and c.strip()}
        if not all_unused and not targets:
            raise UserError("没有指定要销毁的兑换码")
        with self._lock:
            existing = self._load()
            kept, removed, refused, seen = [], [], [], set()
            for item in existing:
                hit = all_unused and not item.used_by or item.code in targets
                if hit:
                    seen.add(item.code)
                    if item.used_by and not include_used:
                        refused.append(item.code)
                        kept.append(item)
                        continue
                    removed.append(item.code)
                    continue
                kept.append(item)
            missing = sorted(targets - seen) if targets else []
            self._save(kept)
            return {
                "removed": len(removed),
                "removed_codes": removed,
                "refused_used": refused,
                "missing": missing,
                "remaining": len(kept),
            }

    def list(self) -> list[RedeemCode]:
        with self._lock:
            return self._load()

    def redeem(self, code: str, user_id: str) -> int:
        """核销：一次性。成功返回点数；无效/已用抛 UserError。"""
        with self._lock:
            codes = self._load()
            found = next((c for c in codes if secrets.compare_digest(c.code, code.strip())), None)
            if found is None:
                raise UserError("兑换码不存在")
            if found.used_by:
                raise UserError("兑换码已被使用")
            found.used_by = user_id
            found.used_at = time.time()
            self._save(codes)
            return found.credits
