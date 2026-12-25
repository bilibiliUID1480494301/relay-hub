"""号池管理面：本地网页，独立进程 + 独立端口。

**为什么独立进程**：管理面能改号池，等于能改上游凭证；推理面只是发请求。
两者同进程的话，网关的一个鉴权漏洞就直接等于号池沦陷。分开跑，网关被打穿也不牵连管理面。

两边只共享一个 `pool.json`：管理面改完立刻写盘，网关侧 `ReloadingRouter` 的配置指纹
一变就热加载，所以改 Key 不用重启网关、不会掐断正在处理的请求。

安全边界（都是刻意的）：
  * 默认只绑回环地址；要绑非回环地址**必须**显式给 `--token`，否则拒绝启动。
  * **上游 Key 是只写的**：读接口一律只回尾 4 位，明文永不进浏览器。
    编辑时留空 = 不改这把 Key（免得为了改个名字把密钥重新贴一遍，也免得它出现在浏览器历史里）。
  * 探活接口会真的发一次上游请求，**会消耗一点额度**，所以只由用户手动点，不做自动轮询。
  * 管理面不做合法审查：`pool add` 加什么渠道是使用者的取舍。这里只做运维。
"""

from __future__ import annotations

import argparse
import fnmatch
import hmac
import json
import sys
import importlib.util
import re
import secrets
import sys
import queue
import threading
import time
import uuid
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from .. import __version__ as relayhub_version
from .. import __version__ as _version
from . import migrate as migrate_module
from . import users as user_module
from . import timerules as timerules_module
from . import mailer as mailer_module
from . import guard as guard_module
from . import peer as peer_module
from . import alerts as alerts_module
from . import notify as notify_module
from . import referral as referral_module
from . import tools_api as tools_module
from . import wallpaper as wallpaper_module
from . import tokens as token_module
from . import persist as persist_module
from . import drift as drift_module
from . import oversell as oversell_module
from . import probe as probe_module
from . import totpauth as totpauth_module
from . import security as security_module
from . import serverstat as serverstat_module
from . import updater as updater_module
from .compat import API_COMPAT
from . import scopes as scope_module
from . import extern_users as extern_module
from .. import paths
from . import atomicio
from . import audit as audit_module
from . import pluginlogs as pluginlogs_module
from . import logstats
from . import reqlog as reqlog_module
from . import toip as toip_module
from . import newapi as newapi_module
from . import providers as providers_module
from .. import fingerprint as fingerprint_module
from . import site as site_module
from .. import pricing as pricing_module
from . import features as features_module
from . import site as site_module
from . import upstream
from .policy import KIND_DEVICE, KIND_IP, PolicyError, PolicyStore
from .users import RedeemStore, UserError, UserPool, hash_password, verify_password

from .pool import (
    SUPPORTED_PROTOCOLS,
    DEFAULT_TIER_DURATIONS,
    is_self_reference,
    PROTOCOL_ANTHROPIC,
    PROTOCOL_OPENAI_CHAT,
    PROTOCOL_GEMINI_API,
    AUTH_MODE_BEARER,
    STRATEGIES,
    KeyPool,
    PoolError,
    UpstreamKey,
    key_from_spec,
)
from .tokens import DownstreamToken, TokenError, TokenPool, generate_token
from .tokens import clean_token_name, TokenError
from .upstream import UpstreamError
# 外观配置的入参白名单：色值只认十六进制 CSS 颜色；图片只认无引号/空白的
# http(s) URL。两者都会被原样拼进公网面板的 <style>，这里不收口就是 CSS 注入。
WEBUI_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3,8}$")
WEBUI_IMAGE_FORBIDDEN = set(' \t\r\n"\'<>\\()')



def _webui_image_ok(url: str) -> bool:
    """背景图 URL 白名单：http(s) 开头，且不含空白/引号/尖括号/反斜杠/圆括号。

    这个 URL 会被原样拼进公网面板的 <style> background-image:url('…')，
    引号或尖括号混进来就是 CSS/HTML 注入；这里用直白的集合判断而不是
    字符类正则——URL 里的引号转义在正则字面量里太容易写错。
    """
    return url.startswith(("http://", "https://")) and not any(c in WEBUI_IMAGE_FORBIDDEN for c in url)


ADMIN_HEADER = "X-Admin-Token"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
def _expired(entry: object, now: float) -> bool:
    """会话条目可能是 {exp, role, user}（新）或裸 float（旧），两种都认。"""
    if isinstance(entry, dict):
        return float(entry.get("exp") or 0) <= now
    return float(entry or 0) <= now


SESSION_COOKIE = "rh_admin_session"
# 反代（nginx 等网关）可能吞掉应用自己发的 Set-Cookie，
# 只在响应里留它自己的会话 cookie。会话 id 因此必须还能从请求头带回来，
# 否则「登录成功 → 刷新变回登录页」永远修不好。
SESSION_HEADER = "X-Admin-Session"
SESSION_TTL = 86400.0

# 登录页：只在设置了 token 的管理面上出现；回环信任模式直接进面板。
LOGIN_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>__SITE__ 管理面登录</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%232563eb'/%3E%3Cpath d='M9 23V9h5l9 9v5h-5l-9-9v9z' fill='%23fff'/%3E%3C/svg%3E">
<style>
 body{font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;
 justify-content:flex-start;box-sizing:border-box;padding:24px clamp(20px,7vw,120px);
 background:#0d141d;color:#eef}
 form{background:rgba(15,22,32,.46);backdrop-filter:blur(16px) saturate(1.15);
 -webkit-backdrop-filter:blur(16px) saturate(1.15);border:1px solid rgba(255,255,255,.16);
 padding:2rem 2.2rem;border-radius:16px;min-width:300px;max-width:400px;width:100%;
 box-sizing:border-box;box-shadow:0 18px 50px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.08)}
 h1{font-size:1.1rem;margin:0 0 1rem;color:#fff}
 form p{color:rgba(255,255,255,.7)!important}
 label{font-size:.82rem;color:rgba(255,255,255,.82)}
 input{width:100%;padding:.55rem .7rem;margin:.4rem 0 1rem;border-radius:9px;
 border:1px solid rgba(255,255,255,.2);background:rgba(255,255,255,.08);color:#fff;
 box-sizing:border-box;outline:none}
 input:focus{border-color:#5eead4;background:rgba(255,255,255,.13)}
 button{width:100%;padding:.6rem;border:0;border-radius:9px;
 background:linear-gradient(135deg,#2dd4bf,#3b82f6);color:#fff;font-size:1rem;font-weight:600;cursor:pointer}
 button:hover{filter:brightness(1.06)}
 .err{color:#fca5a5;min-height:1.2em;font-size:.85rem}
 @media (max-width:768px){
  body{align-items:flex-end;justify-content:center;padding:14px 12px 22px}
  form{max-width:440px;padding:1.35rem 1.25rem;background:rgba(12,20,30,.52)}
 }
.mgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px;margin-top:12px}
.mcard{border:1px solid var(--line,#e5e7eb);border-radius:10px;padding:12px;display:flex;flex-direction:column;gap:8px;min-width:0}
.mhead{display:flex;align-items:center;gap:9px;min-width:0}
.micon{width:28px;height:28px;border-radius:8px;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:600;font-size:13px;flex:0 0 auto}
.mname{font-weight:600;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.msub{font-size:11.5px;opacity:.7;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mint{font-size:11.5px;line-height:1.55;opacity:.78}
.mchips{display:flex;flex-wrap:wrap;gap:4px}
.chip2{font-size:11px;border:1px solid var(--line,#e5e7eb);border-radius:999px;padding:1px 7px;opacity:.85}
.mstats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;font-size:11.5px}
.mstats b{display:block;font-size:13px}
</style></head><body>
<form onsubmit="return doLogin()">
 <h1>__SITE__ 号池管理 · Key Pool Admin</h1>
 <p style="margin:0 0 1rem;color:#9ca3af;font-size:.82rem">入站协议：OpenAI / Anthropic / Gemini · 上游协议：openai-chat / anthropic-messages / gemini-api</p>
 <label>管理面 token / Admin token</label>
 <input id="token" type="password" autofocus>
 <label>动态码 / TOTP（未启用留空）</label>
 <input id="totp" inputmode="numeric" autocomplete="one-time-code">
 <div class="err" id="err"></div>
 <button type="submit">登录 / Sign in</button>
</form>
<script>
async function doLogin(){
  const r = await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({token:(function(){
      var t=document.getElementById('token').value;
      var c=document.getElementById('totp').value.trim();
      return c ? t+':'+c : t;})()})});
  if(r.ok){
    try{var d=await r.json(); if(d&&d.session){localStorage.setItem('rh_sid',d.session);}}catch(e){}
    location.href='/';return false;}
  document.getElementById('err').textContent = r.status===401 ? 'token 或动态码不正确' : ('登录失败：HTTP '+r.status);
  return false;
}
</script></body></html>"""


def is_loopback(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def key_hint(api_key: str) -> str:
    if not api_key:
        return "<无>"
    return f"…{api_key[-4:]}" if len(api_key) > 4 else "…"


def public_key(key: UpstreamKey, now: float) -> dict[str, Any]:
    """给浏览器看的 Key 视图。**永远不含 api_key 明文。**"""
    return {
        "key_id": key.key_id,
        "priority": key.priority,
        "group": key.group,
        "model_mapping": key.model_mapping,
        "model_prices": dict(getattr(key, "model_prices", {}) or {}),
        "label": key.label,
        "protocol": key.protocol,
        "protocols": list(getattr(key, "protocols", ()) or ()),
        "base_url": key.base_url,
        "models": list(key.models),
        "model_windows": dict(key.model_windows),
        "weight": key.weight,
        "note": key.note,
        "enabled": key.enabled,
        "available": key.is_available(now),
        "cooling_down_for": round(key.cooling_down_for(now), 1),
        "cooldown_tier": key.cooldown_tier,
        "credits": key.credits,
        # 计费口径：模型广场要显示价格与「分时/长上下文」标签。
        # 这些是定价信息不是密钥，给管理面看见没风险。
        "price_in_per_1k": key.price_in_per_1k,
        "price_out_per_1k": key.price_out_per_1k,
        "price_cache_read_per_1k": key.price_cache_read_per_1k,
        "cost_multiplier": key.cost_multiplier,
        "peak_hours": list(key.peak_hours),
        "peak_days": list(key.peak_days),
        "peak_multiplier": key.peak_multiplier,
        "long_context_threshold": key.long_context_threshold,
        "long_ctx_in_multiplier": key.long_ctx_in_multiplier,
        "long_ctx_out_multiplier": key.long_ctx_out_multiplier,
        "consecutive_failures": key.consecutive_failures,
        "last_error": key.last_error,
        "key_hint": key_hint(key.api_key),
        "has_key": bool(key.api_key),
        "icon": key.icon,
        "usage": asdict(key.usage),
    }


def probe_key(key: UpstreamKey, model: str | None = None, timeout: float = 15.0) -> dict[str, Any]:
    """对单个渠道发一次最小请求，确认它现在能不能用。

    **会消耗一点上游额度**（max_tokens=1）。只由用户手动触发。
    """
    chosen = model or (key.models[0] if key.models else "probe")
    payload: dict[str, Any] = {
        "model": chosen,
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "ping"}],
    }
    started = time.monotonic()
    try:
        reply = upstream.call_once(key, payload, timeout)
    except UpstreamError as exc:
        return {
            "ok": False,
            "status": exc.status,
            "error": exc.detail,
            "ms": round((time.monotonic() - started) * 1000, 1),
            "retryable": exc.retryable,
        }
    text = ""
    for block in reply.message.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            text += str(block.get("text") or "")
    return {
        "ok": True,
        "status": 200,
        "ms": round((time.monotonic() - started) * 1000, 1),
        "text": text[:200],
        "tokens_in": reply.tokens_in,
        "tokens_out": reply.tokens_out,
    }


def _parse_model_tokens(text: str) -> tuple[list[str], dict[str, int]]:
    """接受 "glm-5.2:1000000, qwen3-32b" 或换行分隔。"""
    models: list[str] = []
    windows: dict[str, int] = {}
    for token in (text or "").replace("\n", ",").split(","):
        model_id, _, ctx = token.partition(":")
        model_id = model_id.strip()
        if not model_id:
            continue
        models.append(model_id)
        if ctx.strip():
            windows[model_id] = int(ctx)
    return models, windows


def _parse_model_prices(raw: Any) -> dict[str, dict[str, float]]:
    """渠道按模型成本：dict 直接用，JSON 字符串先解析；清洗交给 pool。"""
    from .pool import _clean_model_costs

    if raw is None:
        return {}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            raw = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"model_prices 不是合法 JSON：{exc}") from exc
    return _clean_model_costs(raw)


def _parse_mapping_text(text: str) -> dict[str, str] | None:
    """解析模型映射文本：'对外名=上游名'，逗号或换行分隔。空文本 = 无映射。

    格式错（缺 '='）返回 None 让调用方回 400，而不是静默丢掉半截映射。
    """
    mapping: dict[str, str] = {}
    for token in (text or "").replace("\n", ",").split(","):
        if not token.strip():
            continue
        public, _, up = token.partition("=")
        if not public.strip() or not up.strip():
            return None
        mapping[public.strip()] = up.strip()
    return mapping


def _apply_user_settings(
    pool: UserPool,
    *,
    allow_register=None,
    default_quota=None,
    price_in=None,
    price_out=None,
    groups=None,
    peak_hours=None,
    peak_multiplier=None,
    timezone=None,
    per_call=None,
    time_rules=None,
    model_prices=None,
) -> None:
    """计费规则/注册开关的 PUT 应用。None = 不改。"""
    if time_rules is not None:
        pool.time_rules_raw = list(time_rules)
        pool.time_rules = timerules_module.compile_rules(pool.time_rules_raw)
    if timezone is not None:
        pool.timezone = str(timezone).strip() or "Asia/Shanghai"
    if per_call is not None:
        pool.per_call = max(0.0, float(per_call))
    if allow_register is not None:
        pool.allow_register = bool(allow_register)
    if default_quota is not None:
        pool.default_quota = max(0, int(default_quota))
    if price_in is not None:
        pool.price_in_per_1k = max(0.0, float(price_in))
    if price_out is not None:
        pool.price_out_per_1k = max(0.0, float(price_out))
    if model_prices is not None:
        # 按模型单价：dict 直接用；JSON 字符串先解析。清洗交给 UserPool。
        parsed = model_prices
        if isinstance(parsed, str):
            try:
                parsed = json.loads(parsed)
            except (ValueError, TypeError):
                raise ValueError("model_prices 不是合法 JSON")
        pool.model_prices = pool._clean_model_prices(parsed)
    if groups is not None and isinstance(groups, dict):
        cleaned = {str(k).strip(): max(0.0, float(v)) for k, v in groups.items() if str(k).strip()}
        if cleaned:
            pool.groups = cleaned
    if peak_hours is not None:
        try:
            pool.peak_hours = {
                int(h) for h in (peak_hours or []) if 0 <= int(h) <= 23
            }
        except (TypeError, ValueError):
            pass
    if peak_multiplier is not None:
        pool.peak_multiplier = max(1.0, float(peak_multiplier))


def decorate_admin_html(html: str, site_name: str) -> str:
    """管理面（控制台 + 登录页）统一注入壁纸与半透明内容底。

    独立管理台（AdminServer）与嵌入式 /_admin 都必须走这里，否则会出现
    「用户面板有背景、控制台/登录页没有」的不一致。
    """
    html = site_module.render(html, site_name)
    try:
        cfg = json.loads(paths.webui_theme_path().read_text(encoding="utf-8"))
        bg = wallpaper_module.body_css(cfg)
    except (OSError, ValueError):
        bg = ""
    if bg:
        html = html.replace(
            "</head>",
            "<style id=\"rh-wallpaper\">" + bg +
            ".wrap{background:rgba(255,255,255,.84);border-radius:16px;"
            "padding:18px 20px;box-shadow:0 8px 30px rgba(38,33,92,.10)}</style></head>",
            1,
        )
        # 轮换 / API 模式：管理面也跟同一份配置走，否则「设了轮换却只有面板在变」
        spin = wallpaper_module.rotate_script(cfg)
        if spin:
            html = html.replace("</body>", spin + "</body>", 1)
    return html


class AdminHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # 跟随包版本（与 /health、agent card 同一份），别再写死一个数字。
    server_version = f"relayhub-admin/{relayhub_version}"

    def version_string(self) -> str:
        """Server 头只报自己的名字和版本，不带 Python 版本（信息泄露）。"""
        return self.server_version

    # -- 基础设施 --------------------------------------------------------

    @property
    def pool_path(self) -> Path:
        return self.server.pool_path  # type: ignore[attr-defined]

    @property
    def token(self) -> str | None:
        return self.server.token  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if self.server.verbose:  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _site_name(self) -> str:
        """当前站点名（登录页/控制台标题用），随 site.json 改动即时生效。"""
        return site_module.load_site(paths.site_path()).name

    def _send_html(self, html: str) -> None:
        html = decorate_admin_html(html, self._site_name())
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    # 请求级身份：owner | admin | viewer。版本号只给 owner（见 _state）
    role: str = ""
    username: str = ""
    extra_scopes: list[str] = []

    def _authorized(self) -> bool:
        if not self.token:
            return True
        supplied = self.headers.get(ADMIN_HEADER, "")
        if not supplied:
            query = parse_qs(urlsplit(self.path).query)
            supplied = (query.get("token") or [""])[0]
        if supplied and self.server._token_ok(supplied):  # type: ignore[attr-defined]
            self.role = "owner"   # 持有管理 token 视为站长
            return True
        # 登录会话：浏览器登录一次后用 HttpOnly cookie，免去把 token 长期挂在 URL 里
        principal = self._session_principal()
        if principal is not None:
            self.role = principal["role"]
            self.username = principal["user"]
            self.extra_scopes = principal.get("scopes") or []
            return True
        return False

    # -- 登录会话 ----------------------------------------------------------

    def _session_principal(self) -> dict[str, str] | None:
        sid = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE and value:
                sid = value
                break
        if not sid:
            # 反代会吞 Set-Cookie，浏览器改把这个 id 放在请求头里带回来。
            sid = (self.headers.get(SESSION_HEADER) or "").strip()
        if not sid:
            return None
        sessions = self.server.sessions  # type: ignore[attr-defined]
        entry = sessions.get(sid)
        if entry is None or _expired(entry, time.time()):
            return None
        if isinstance(entry, dict):
            return {
                "role": str(entry.get("role") or "owner"),
                "user": str(entry.get("user") or ""),
                "scopes": list(entry.get("scopes") or []),
            }
        return {"role": "owner", "user": "", "scopes": []}   # 旧格式（只有过期时间）

    def _session_valid(self) -> bool:
        """校验 Cookie 里的会话 id。会话表在 AdminServer 内存里，重启即失效。"""
        sid = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE and value:
                sid = value
                break
        if not sid:
            sid = (self.headers.get(SESSION_HEADER) or "").strip()
        if not sid:
            return False
        sessions = self.server.sessions  # type: ignore[attr-defined]
        expires = sessions.get(sid)
        if expires is None:
            return False
        if time.time() >= expires:
            with self.server.session_lock:  # type: ignore[attr-defined]
                sessions.pop(sid, None)
            return False
        return True

    def _start_session(self, role: str = "owner", username: str = "", scopes: list[str] | None = None) -> str:
        """sessions[sid] = {exp, role, user}：会话必须记住「是谁」，否则 RBAC 无从判断。"""
        sid = secrets.token_urlsafe(24)
        sessions = self.server.sessions  # type: ignore[attr-defined]
        with self.server.session_lock:  # type: ignore[attr-defined]
            now = time.time()
            for key in [k for k, v in sessions.items() if _expired(v, now)]:
                sessions.pop(key, None)
            sessions[sid] = {"exp": now + SESSION_TTL, "role": role, "user": username, "scopes": scopes}
        return sid

    def _end_session(self) -> None:
        sid = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE and value:
                sid = value
                break
        if not sid:
            sid = (self.headers.get(SESSION_HEADER) or "").strip()
        if sid:
            with self.server.session_lock:  # type: ignore[attr-defined]
                self.server.sessions.pop(sid, None)  # type: ignore[attr-defined]

    def _verify_admin_account(self, username: str, password: str) -> dict[str, Any] | None:
        """管理面账号登录：复用用户库的 pbkdf2 校验，只允许 role=admin 的账号。"""
        try:
            pool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            return None
        for user in getattr(pool, "users", []):
            if user.username != username or not user.enabled:
                continue
            if not verify_password(password, user.password_hash):
                return None
            if user.role != "admin":
                return None    # 普通用户不能进管理面
            return {"role": "admin", "user": user.username, "scopes": list(getattr(user, "scopes", []) or [])}
        return None

    def _login(self) -> None:
        """POST /login：管理面令牌换一个会话 cookie（网页「登录」）。"""
        if not self.token:
            self._error(400, "本管理面未设置 token（回环信任模式），无需登录")
            return
        body = self._read_json()
        if body is None:
            return
        supplied = str(body.get("token") or "")
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")

        if supplied and self.server._token_ok(supplied):  # type: ignore[attr-defined]
            sid = self._start_session("owner", "")
        elif username and password:
            user = self._verify_admin_account(username, password)
            if user is None:
                self._error(401, "账号或密码不正确")
                return
            sid = self._start_session(
                "admin" if user.get("role") == "admin" else "viewer",
                username,
                list(user.get("scopes") or []),
            )
            audit_module.record(
                "admin.login", path=self.server.audit_path,  # type: ignore[attr-defined]
                principal=username, role=sid and ("admin" if user.get("role") == "admin" else "viewer"),
            )
        else:
            self._error(401, "token 或账号密码不正确")
            return
        # 会话 id 也放进响应体：反代吞 Set-Cookie 时前端仍能把它存下来、
        # 之后用 X-Admin-Session 头带回来（见 _session_principal）。
        raw = json.dumps({"session": sid, "role": self.role or "owner",
                          "user": self.username or ""}, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header(
            "Set-Cookie",
            f"{SESSION_COOKIE}={sid}; HttpOnly; Path=/; SameSite=Strict; Max-Age={int(SESSION_TTL)}",
        )
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _logout(self) -> None:
        self._end_session()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header(
            "Set-Cookie", f"{SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0"
        )
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._error(400, "Content-Length 非法")
            return None
        raw = self.rfile.read(length) if length else b""
        try:
            parsed = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._error(400, f"请求体不是合法 JSON：{exc}")
            return None
        if not isinstance(parsed, dict):
            self._error(400, "请求体必须是 JSON 对象")
            return None
        return parsed

    # -- 号池读写 --------------------------------------------------------

    def _state(self) -> dict[str, Any]:
        # 请求路径是延迟落盘的：管理面要看到最新用量，先冲一次
        persist_module.flush_all()
        now = time.time()
        pool = KeyPool.load(self.pool_path)
        # 模型广场对外售价：按用户计费配置（分组倍率 × 当前时段倍率）折算，
        # 不再依赖渠道进价字段——渠道价没配时广场不能显示成「未配置价格」。
        pricing: dict[str, Any] = {
            "display_group": "", "group_multiplier": 1.0, "models": {},
        }
        try:
            upool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
            groups = dict(getattr(upool, "groups", {}) or {})
            only = next(iter(groups)) if len(groups) == 1 else ""
            mult = float(groups.get(only, 1.0)) if only else 1.0
            rules = list(getattr(upool, "time_rules", []) or [])
            quotes: dict[str, dict[str, Any]] = {}
            for name, spec in (getattr(upool, "model_prices", {}) or {}).items():
                if not isinstance(spec, dict):
                    continue
                meta = (
                    upool.model_meta_for(name)
                    if hasattr(upool, "model_meta_for") else {}
                )
                unit = str(spec.get("unit") or "")
                unit_price = float(spec.get("unit_price") or 0.0)
                unit_tokens = float(spec.get("unit_tokens") or 0.0)
                per_call_only = "per_call" in spec and "in" not in spec and "out" not in spec
                if (unit and unit_price > 0) or per_call_only:
                    base_in = base_out = base_cache = 0.0
                else:
                    base_in = float(spec.get("in", upool.price_in_per_1k))
                    base_out = float(spec.get("out", upool.price_out_per_1k))
                    # 缓存读单价：模型 cache_in 优先，其次站点缓存价，最后按输入价 × 命中比例
                    cache_raw = spec.get("cache_in")
                    if cache_raw is not None:
                        base_cache = float(cache_raw)
                    elif getattr(upool, "cache_read_price_per_1k", None) is not None:
                        base_cache = float(upool.cache_read_price_per_1k)
                    else:
                        base_cache = base_in * float(getattr(upool, "cache_read_ratio", 0.1) or 0.0)
                tmult = float(upool.time_multiplier(now, model=name))
                no_time = bool(unit and spec.get("no_time", True))
                if no_time:
                    tmult = 1.0
                has_rule = (not no_time) and any(
                    rule.get("models") is None
                    or any(fnmatch.fnmatchcase(str(name), pat) for pat in (rule.get("models") or []))
                    for rule in rules
                )
                quote = {
                    "price_in_per_1m": round(base_in * mult * tmult * 1000, 4),
                    "price_out_per_1m": round(base_out * mult * tmult * 1000, 4),
                    "price_cache_per_1m": round(base_cache * mult * tmult * 1000, 4),
                    "per_call": round(float(spec.get("per_call", 0.0) or 0.0) * mult * tmult, 6),
                    "unit": unit,
                    "unit_price": round(unit_price * mult * tmult, 8) if unit else 0,
                    "unit_tokens": unit_tokens if unit else 0,
                    "long_ctx": None,
                    "intro": str(meta.get("intro") or ""),
                    "vendor": str(meta.get("vendor") or ""),
                    "tags": list(meta.get("tags") or []),
                    "group_multiplier": round(mult, 4),
                    "time_multiplier": round(tmult, 4),
                    "has_time_rule": has_rule,
                }
                lc = spec.get("long_ctx")
                if isinstance(lc, dict) and int(lc.get("threshold") or 0) > 0:
                    lc_in = float(lc.get("in_mult") or 1.0)
                    lc_out = float(lc.get("out_mult") or 1.0)
                    quote["long_ctx"] = {
                        "threshold": int(lc["threshold"]),
                        "in_mult": lc_in,
                        "out_mult": lc_out,
                        "price_in_per_1m": round(base_in * lc_in * mult * tmult * 1000, 4),
                        "price_out_per_1m": round(base_out * lc_out * mult * tmult * 1000, 4),
                    }
                quotes[str(name)] = quote
            pricing = {
                "display_group": only,
                "group_multiplier": round(mult, 4),
                "models": quotes,
            }
        except Exception:
            pass
        return {
            "pool_path": str(self.pool_path),
            "exists": self.pool_path.is_file(),
            "site_name": site_module.load_site(paths.site_path()).name,
            "version": relayhub_version if self.role == "owner" else "hidden",
            "role": self.role or "owner",
            "scopes": sorted(
                set(scope_module.ROLE_SCOPES.get(self.role or "owner", ())) | set(self.extra_scopes)
            ),
            "strategy": pool.strategy,
            "strategies": list(STRATEGIES),
            "failure_threshold": pool.failure_threshold,
            "cooldown_tiers": pool.cooldown_tiers,
            "protocols": list(SUPPORTED_PROTOCOLS),   # 别再手写清单：漏过 gemini-api
            "api_compat": API_COMPAT,
            "totals": asdict(pool.totals()),
            "keys": [public_key(key, now) for key in pool.keys],
            "pricing": pricing,
        }

    def _mutate(self, change: Callable[[KeyPool], Any]) -> Any:
        """读盘 → 改 → 写回，并留下审计。

        读盘而不是用内存副本，是为了别把网关刚写进去的用量抹掉。
        窗口只有「读」到「写」之间那几微秒，最坏情况是丢掉一个请求的计数增量，
        不会丢 Key——所以这里不做跨进程锁，但要知道这个取舍。

        审计只记 method + 路由，**不记请求体**：加/改渠道的 body 里有上游 Key
        明文，审计文件是明文 JSONL，把密钥抄进去就制造了一个新的泄露面。
        """
        pool = KeyPool.load(self.pool_path)
        result = change(pool)
        pool.save(self.pool_path)
        audit_module.record(
            "pool.mutate",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            method=self.command,
            route=self.path.split("?")[0],
        )
        return result

    def _find(self, pool: KeyPool, identifier: str) -> UpstreamKey | None:
        return pool.get(identifier) or pool.find_by_label(identifier)

    # -- 路由 ------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path == "/":
            # 页面本身不含密钥，但仍要求凭证，免得内网里谁都能看到号池结构。
            # 设置了 token 时，未登录的浏览器拿到的是登录页而不是裸 401。
            if not self._authorized():
                if self.token:
                    self._send_html(LOGIN_HTML)
                    return
                self._error(401, "缺少或错误的 token（?token=… 或 X-Admin-Token）")
                return
            self._send_html(PAGE_HTML)
            return
        if path == "/api/state":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, self._state())
            return
        if path == "/api/oversell":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, self._oversell())
            return
        if path == "/api/drift":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            store = drift_module.Store(paths.drift_path())
            self._send_json(200, {
                "summary": store.summary(),
                "note": "响应特征变化只代表上游实现/口径变了，不代表模型变差",
            })
            return
        if path == "/api/probes":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            store = probe_module.Store(paths.probes_path())
            self._send_json(200, {
                "probes": probe_module.prompts(),
                "summary": store.summary(),
                "disclaimer": "原始回答原样展示，不做自动判定",
            })
            return
        if path == "/api/server/status":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, self._server_status())
            return
        if path == "/api/deploy/check":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, self._deploy_check())
            return
        if path == "/api/security":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, self._security_state())
            return
        if path == "/api/plugin-costs":
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            query = parse_qs(urlsplit(self.path).query)
            try:
                days = max(1, min(90, int((query.get("days") or ["7"])[0])))
            except ValueError:
                days = 7
            self._send_json(200, self._plugin_costs(days))
            return
        if path == "/api/events":
            # SSE：状态变化 + 心跳。比轮询省请求，也不需要实现 WebSocket。
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._events()
            return
        if path == "/api/totp/recovery":
            # handler 支持 GET（只报剩余数量），但 GET 分发原先没把这条路径接过来，
            # 于是「查看剩余恢复码」永远 404——补在这里，别塞进 read_routes（那里
            # 走 _send_json(200, fn())，而 _totp_recovery 自己写响应）。
            self._handle("GET")
            return
        if path == "/api/requests" and (parse_qs(urlsplit(self.path).query)
                                        .get("format") or [""])[0] == "csv":
            self._requests_csv()
            return
        read_routes = {
            "/api/clients": self._clients_state,
            "/api/tokens": self._tokens_state,
            "/api/extern": self._extern_state,
            "/api/users": self._users_state,
            "/api/codes": self._codes_state,
            "/api/requests": self._requests_state,
            "/api/logs/summary": self._logs_summary,
            "/api/usage": self._usage_state,
            "/api/audit": self._audit_state,
            "/api/audit/export": self._audit_export,
            "/api/plugins": self._plugins_state,
            "/api/toip": self._toip_state,
            "/api/toip/otpauth": self._toip_otpauth,
            "/api/webui": self._webui_state,
            "/api/mail": self._mail_state,
            "/api/peers": self._peer_state,
            "/api/guard": self._guard_state,
            "/api/tools": self._tools_state,
            "/api/alerts": self._alerts_state,
            "/api/notify": self._notify_state,
            "/api/referral": self._referral_state,
            "/api/policy": lambda: self.server.policy.state(),
            "/api/features": lambda: features_module.load(paths.features_path()),
            "/api/providers": providers_module.catalog,
            "/api/announcement": lambda: _announcement_payload(),
            "/api/fingerprint": lambda: fingerprint_module.Store(
                self.pool_path.with_name("fingerprints.json")
            ).state,
        }
        if path in read_routes:
            if not self._authorized():
                self._error(401, "缺少或错误的 token")
                return
            self._send_json(200, read_routes[path]())
            return
        self._error(404, f"未知路径 {self.path.split('?')[0]}")

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path.rstrip("/")
        if path == "/login":
            self._login()
            return
        if path == "/logout":
            self._logout()
            return
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle("DELETE")

    def _totp_recovery(self) -> None:
        """恢复码：owner 才能生成；GET 只报剩余数量。"""
        if self.role != "owner":
            self._error(403, "只有站长可以管理恢复码")
            return
        store = self.server._recovery()  # type: ignore[attr-defined]
        if self.command == "GET":
            self._send_json(200, {"remaining": store.remaining()})
            return
        codes = store.regenerate()
        audit_module.record(
            "totp.recovery_generated", path=self.server.audit_path,  # type: ignore[attr-defined]
            count=str(len(codes)),
        )
        self._send_json(200, {
            "codes": codes,
            "remaining": store.remaining(),
            "note": "只显示这一次；旧码已全部作废。每个码只能用一次",
        })

    def _handle(self, method: str) -> None:
        if not self._authorized():
            self._error(401, "缺少或错误的 token")
            return
        parts = [unquote(segment) for segment in urlsplit(self.path).path.strip("/").split("/")]
        # 期望形态：api / keys [ / <id> [ / probe ] ] | api / settings
        known = parts[:2] in (
            ["api", "keys"], ["api", "tokens"],
            ["api", "users"], ["api", "codes"], ["api", "policy"],
            ["api", "extern"],
            ["api", "newapi"], ["api", "features"], ["api", "probe"], ["api", "pricing"], ["api", "fingerprint"], ["api", "announcement"], ["api", "theme"], ["api", "update"],
            ["api", "export"], ["api", "import"], ["api", "codes"], ["api", "totp"],
            ["api", "events"],
        ) or parts in (
            ["api", "settings"], ["api", "webui"],
        )
        if not known:
            self._error(404, f"未知路径 {self.path.split('?')[0]}")
            return
        # 写操作统一按资源查 scope（默认拒绝）：客户端藏按钮不算安全边界。
        if method != "GET" and len(parts) >= 2:
            needed = scope_module.WRITE_SCOPES.get(parts[1])
            if needed and not scope_module.allowed(self.role or "owner", needed, self.extra_scopes):
                audit_module.record(
                    "admin.denied", path=self.server.audit_path,  # type: ignore[attr-defined]
                    principal=self.username or self.role, scope=needed,
                )
                self._error(403, f"权限不足：需要 {needed}")
                return

        if parts == ["api", "totp", "recovery"] and method in ("GET", "POST"):
            self._totp_recovery()
            return

        if parts == ["api", "export"] and method == "POST":
            if self.role != "owner":
                self._error(403, "只有站长可以导出迁移包")
                return
            self._export_bundle()
            return

        if parts == ["api", "import"] and method == "POST":
            if self.role != "owner":
                self._error(403, "只有站长可以导入迁移包")
                return
            self._import_bundle()
            return

        if parts == ["api", "update", "rollback"] and method == "POST":
            self._update_rollback()
            return

        if parts == ["api", "update", "install"] and method == "POST":
            self._update_install()
            return

        if parts == ["api", "theme"] and method == "POST":
            body = self._read_json() or {}
            current = site_module.load_site(paths.site_path())
            site_module.save_site(
                paths.site_path(), current.name,
                theme_primary=body.get("primary"),
                theme_bg=body.get("bg"),
                theme_logo=body.get("logo"),
            )
            audit_module.record("site.theme", path=self.server.audit_path)  # type: ignore[attr-defined]
            self._send_json(200, {"ok": True})
            return

        if parts == ["api", "announcement"] and method == "POST":
            self._set_announcement()
            return

        if parts == ["api", "fingerprint"] and method == "POST":
            self._fingerprint_scan()
            return

        if parts == ["api", "pricing"] and method == "POST":
            self._pricing()
            return

        if parts == ["api", "probe"] and method == "POST":
            self._probe_provider()
            return

        if parts == ["api", "features"]:
            if method == "GET":
                self._send_json(200, features_module.load(paths.features_path()))
                return
            if method == "POST":
                body = self._read_json() or {}
                values = features_module.save(paths.features_path(), body)
                audit_module.record(
                    "features.update",
                    path=self.server.audit_path,  # type: ignore[attr-defined]
                    values=json.dumps(values, ensure_ascii=False),
                )
                self._send_json(200, values)
                return
            self._error(405, "GET 或 POST")
            return

        if parts[:2] == ["api", "newapi"]:
            if parts == ["api", "newapi"] and method == "POST":
                self._newapi_probe()
                return
            if parts == ["api", "newapi", "cost"] and method == "POST":
                self._newapi_cost()
                return
            self._error(405, "用 POST：/api/newapi 或 /api/newapi/cost")
            return

        if parts == ["api", "policy"]:
            if method == "GET":
                self._send_json(200, self.server.policy.state())
                return
            if method == "POST":
                self._mutate_policy()
                return
            self._error(405, "策略：GET 查看 / POST 设置")
            return
        if parts == ["api", "settings"]:
            if method != "PUT":
                self._error(405, "设置只支持 PUT")
                return
            self._update_settings()
            return
        if parts == ["api", "referral"]:
            if method != "POST":
                self._error(405, "推荐计划：GET 查看 / POST 保存")
                return
            self._update_referral()
            return

        if parts == ["api", "notify"]:
            if method != "POST":
                self._error(405, "推送通道：GET 查看 / POST 保存")
                return
            self._update_notify()
            return

        if parts == ["api", "notify", "test"]:
            if method != "POST":
                self._error(405, "用 POST 触发一次测试推送")
                return
            self._test_notify()
            return

        if parts == ["api", "alerts"]:
            if method != "POST":
                self._error(405, "预警配置：GET 查看 / POST 保存")
                return
            self._update_alerts()
            return

        if parts == ["api", "tools"]:
            if method != "POST":
                self._error(405, "tools 配置：GET 查看 / POST 保存")
                return
            self._update_tools()
            return

        if parts == ["api", "guard"]:
            if method != "POST":
                self._error(405, "安全检测：GET 查看 / POST 保存")
                return
            self._update_guard()
            return

        if parts[:2] == ["api", "mail"]:
            if method != "POST":
                self._error(405, "邮件设置：GET 查看 / POST 保存")
                return
            if parts == ["api", "mail"]:
                self._update_mail()
                return
            if parts == ["api", "mail", "test"]:
                self._test_mail()
                return
            self._error(404, "未知邮件接口")
            return

        if parts == ["api", "webui"]:
            if method != "POST":
                self._error(405, "外观只支持 POST 保存")
                return
            self._update_webui()
            return
        if parts[:2] == ["api", "tokens"]:
            self._handle_tokens(method, parts)
            return
        if parts[:2] == ["api", "users"]:
            self._handle_users(method, parts)
            return
        if parts[:2] == ["api", "codes"]:
            self._handle_codes(method, parts)
            return
        if parts[:2] == ["api", "extern"]:
            self._handle_extern(method, parts)
            return
        if len(parts) == 2:
            if method != "POST":
                self._error(405, "添加渠道用 POST /api/keys")
                return
            self._add_key()
            return
        identifier = parts[2]
        if len(parts) == 4 and parts[3] == "price":
            if method != "POST":
                self._error(405, "拉取价格用 POST /api/keys/<id>/price")
                return
            self._pull_price(identifier)
            return
        if len(parts) == 4 and parts[3] == "models":
            if method != "POST":
                self._error(405, "拉取模型清单用 POST /api/keys/<id>/models")
                return
            self._fetch_models(identifier)
            return
        if len(parts) == 4 and parts[3] == "probe":
            if method != "POST":
                self._error(405, "探活用 POST /api/keys/<id>/probe")
                return
            self._probe(identifier)
            return
        if len(parts) != 3:
            self._error(404, f"未知路径 {self.path.split('?')[0]}")
            return
        if method == "PUT":
            self._update_key(identifier)
        elif method == "DELETE":
            self._delete_key(identifier)
        else:
            self._error(405, f"{method} 不支持")

    # -- 各动作 ----------------------------------------------------------

    def _add_key(self) -> None:
        body = self._read_json()
        if body is None:
            return
        if not str(body.get("base_url") or "").strip():
            self._error(400, "缺少 base_url")
            return
        models, windows = _parse_model_tokens(str(body.get("models_text") or ""))
        if is_self_reference(str(body.get("base_url") or "")):
            self._error(400, "base_url 指向本网关自己——这会构成转发自环，已拒绝")
            return
        mapping = _parse_mapping_text(str(body.get("mapping_text") or ""))
        if mapping is None:
            self._error(400, "模型映射格式不合法，期望 '对外名=上游名' 用逗号分隔")
            return
        try:
            key = key_from_spec(
                {
                    "base_url": body.get("base_url"),
                    "api_key": body.get("api_key") or "",
                    "protocol": body.get("protocol") or PROTOCOL_ANTHROPIC,
                    "protocols": [str(p) for p in (body.get("protocols") or [])],
                    "label": body.get("label"),
                    "models": models,
                    "model_windows": windows,
                    "model_mapping": mapping,
                    "priority": int(body.get("priority") or 0),
                    "group": str(body.get("group") or "").strip() or "default",
                    "cost_multiplier": float(body.get("cost_multiplier") if body.get("cost_multiplier") not in (None, "") else 1.0),
                    "model_prices": _parse_model_prices(body.get("model_prices")),
                    "price_in_per_1k": float(body.get("price_in_per_1k") or 0.0),
                    "price_out_per_1k": float(body.get("price_out_per_1k") or 0.0),
                    "price_cache_read_per_1k": float(body.get("price_cache_read_per_1k") or 0.0),
                    "icon": str(body.get("icon") or ""),
                    "peak_hours": [int(h) for h in (body.get("peak_hours") or []) if 0 <= int(h) <= 23],
                    "peak_days": [int(d) for d in (body.get("peak_days") or []) if 1 <= int(d) <= 7],
                    "peak_multiplier": float(body.get("peak_multiplier") if body.get("peak_multiplier") not in (None, "") else 1.0),
                    "long_context_threshold": int(body.get("long_context_threshold") or 0),
                    "long_ctx_in_multiplier": float(body.get("long_ctx_in_multiplier") or 1.0),
                    "long_ctx_out_multiplier": float(body.get("long_ctx_out_multiplier") or 1.0),
                    "note": body.get("note") or "",
                }
            )
        except (PoolError, ValueError) as exc:
            self._error(400, f"参数不合法：{exc}")
            return

        def change(pool: KeyPool) -> None:
            if pool.find_by_label(key.label):
                raise PoolError(f"名称已存在：{key.label}")
            pool.add(key)

        try:
            self._mutate(change)
        except PoolError as exc:
            self._error(409, str(exc))
            return
        self._send_json(200, self._state())

    def _update_key(self, identifier: str) -> None:
        body = self._read_json()
        if body is None:
            return
        # api_key 留空 = 不改。这样改个名字不需要重新贴一遍密钥。
        new_secret = str(body.get("api_key") or "")
        models_text = body.get("models_text")
        models: list[str] | None = None
        windows: dict[str, int] = {}
        if models_text is not None:
            models, windows = _parse_model_tokens(str(models_text))

        def change(pool: KeyPool) -> None:
            key = self._find(pool, identifier)
            if key is None:
                raise PoolError(f"找不到渠道 {identifier}")
            if body.get("label") is not None and str(body["label"]).strip():
                wanted = str(body["label"]).strip()
                clash = pool.find_by_label(wanted)
                if clash is not None and clash.key_id != key.key_id:
                    raise PoolError(f"名称已被占用：{wanted}")
                key.label = wanted
            if body.get("protocol"):
                key.protocol = str(body["protocol"])
            if body.get("protocols") is not None:
                # 附加协议（多选）：空列表 = 清空回单协议。未知协议直接 400，
                # 不静默过滤——写错协议名却不报错，排障时会以为声明生效了。
                extra = [str(p).strip() for p in (body["protocols"] or []) if str(p).strip()]
                bad = [p for p in extra if p not in SUPPORTED_PROTOCOLS]
                if bad:
                    self._error(400, f"未知协议：{bad}，可选 {SUPPORTED_PROTOCOLS}")
                    return
                key.protocols = tuple(dict.fromkeys(p for p in extra if p != key.protocol))
            if body.get("base_url"):
                key.base_url = str(body["base_url"]).strip()
            if new_secret:
                key.api_key = new_secret
            if models is not None:
                key.models = tuple(models)
                key.model_windows = windows
            if body.get("mapping_text") is not None:
                mapping = _parse_mapping_text(str(body["mapping_text"]))
                if mapping is None:
                    self._error(400, "模型映射格式不合法，期望 '对外名=上游名' 用逗号分隔")
                    return
                key.model_mapping = mapping
            if body.get("priority") is not None:
                key.priority = int(body["priority"] or 0)
            if body.get("group") is not None:
                key.group = str(body["group"] or "").strip() or "default"
            if body.get("cost_multiplier") is not None:
                key.cost_multiplier = float(body["cost_multiplier"] or 0.0)
            if body.get("model_prices") is not None:
                key.model_prices = _parse_model_prices(body.get("model_prices"))
            if body.get("price_in_per_1k") is not None:
                key.price_in_per_1k = float(body["price_in_per_1k"] or 0.0)
            if body.get("price_out_per_1k") is not None:
                key.price_out_per_1k = float(body["price_out_per_1k"] or 0.0)
            if body.get("price_cache_read_per_1k") is not None:
                key.price_cache_read_per_1k = float(body["price_cache_read_per_1k"] or 0.0)
            if body.get("icon") is not None:
                key.icon = str(body.get("icon") or "")
            if body.get("peak_days") is not None:
                key.peak_days = [int(d) for d in (body.get("peak_days") or []) if 1 <= int(d) <= 7]
            if body.get("peak_hours") is not None:
                key.peak_hours = [int(h) for h in (body.get("peak_hours") or []) if 0 <= int(h) <= 23]
            if body.get("peak_multiplier") is not None:
                key.peak_multiplier = float(body["peak_multiplier"] or 1.0)
            if body.get("long_context_threshold") is not None:
                key.long_context_threshold = int(body["long_context_threshold"] or 0)
            if body.get("long_ctx_in_multiplier") is not None:
                key.long_ctx_in_multiplier = float(body["long_ctx_in_multiplier"] or 1.0)
            if body.get("long_ctx_out_multiplier") is not None:
                key.long_ctx_out_multiplier = float(body["long_ctx_out_multiplier"] or 1.0)
            if body.get("note") is not None:
                key.note = str(body["note"])
            if body.get("weight") is not None:
                key.weight = int(body["weight"])
            if body.get("enabled") is not None:
                enabled = bool(body["enabled"])
                key.enabled = enabled
                if enabled:
                    key.consecutive_failures = 0
                    key.disabled_until = 0.0
                    pool.config_epoch += 1
            # 手动重置熔断：让一个被判冷却的渠道立刻重新参与。
            # 冷却态是 serve 内存里的东西，config_epoch 自增才能让它热加载到清理后的文件。
            if body.get("reset_breaker"):
                key.consecutive_failures = 0
                key.disabled_until = 0.0
                key.last_error = ""
                pool.config_epoch += 1

        try:
            self._mutate(change)
        except (PoolError, ValueError) as exc:
            self._error(409 if "找不到" not in str(exc) else 404, str(exc))
            return
        self._send_json(200, self._state())

    def _pull_price(self, identifier: str) -> None:
        """按渠道的价格接口（或请求里给的 url）拉一次单价并写回。

        约定返回的是「已换算成每 1k token」的数字，网关不做币种/倍率猜算。
        """
        body = self._read_json() or {}
        applied: dict = {}

        def change(pool: KeyPool) -> None:
            key = pool.find(identifier) or pool.find_by_label(identifier)
            if key is None:
                raise PoolError(f"找不到渠道 {identifier}")
            url = str(body.get("url") or key.price_source or "").strip()
            if not url:
                raise PoolError("该渠道没有配置价格接口：先在请求里给 url，或保存 price_source")
            try:
                parsed = pricing_module.fetch_unit_prices(
                    url, key.api_key if body.get("with_key") else ""
                )
            except pricing_module.PricingError as exc:
                raise PoolError(str(exc)) from exc
            key.price_in_per_1k = parsed["price_in_per_1k"]
            key.price_out_per_1k = parsed["price_out_per_1k"]
            if parsed.get("peak_hours"):
                key.peak_hours = list(parsed["peak_hours"])
            if parsed.get("peak_multiplier"):
                key.peak_multiplier = float(parsed["peak_multiplier"])
            if body.get("save_source"):
                key.price_source = url
            applied.update(parsed)
            applied["label"] = key.label
            pool.config_epoch += 1

        try:
            self._mutate(change)
        except (PoolError, ValueError) as exc:
            self._error(400, str(exc))
            return
        self._send_json(200, {"ok": True, "applied": applied, "state": self._state()})

    def _delete_key(self, identifier: str) -> None:
        def change(pool: KeyPool) -> None:
            if not pool.remove(identifier):
                raise PoolError(f"找不到渠道 {identifier}")

        try:
            self._mutate(change)
        except PoolError as exc:
            self._error(404, str(exc))
            return
        self._send_json(200, self._state())

    def _update_settings(self) -> None:
        body = self._read_json()
        if body is None:
            return
        # 站点个性化命名（对标 new-api 的 SystemName）：可单独改，不牵动号池。
        if body.get("site_name") is not None:
            site = site_module.save_site(paths.site_path(), body["site_name"])
            audit_module.record(
                "site.rename",
                path=self.server.audit_path,  # type: ignore[attr-defined]
                name=site.name,
            )
        site_only = (
            body.get("site_name") is not None
            and not str(body.get("strategy") or "")
            and "failure_threshold" not in body
            and "cooldown_tiers" not in body
        )
        if site_only:
            self._send_json(200, self._state())
            return
        try:
            strategy = str(body.get("strategy") or "")
            threshold = int(body.get("failure_threshold") or 0)
            raw_tiers = body.get("cooldown_tiers") or {}
            if not isinstance(raw_tiers, dict):
                raise ValueError("cooldown_tiers 必须是对象")
            tiers = {}
            for name in sorted(DEFAULT_TIER_DURATIONS):
                seconds = float(raw_tiers.get(name) or 0)
                if seconds <= 0:
                    raise ValueError(f"{name} 档冷却秒数必须 > 0")
                tiers[name] = seconds
            if strategy not in STRATEGIES:
                raise ValueError(f"策略只能是 {list(STRATEGIES)}")
            if threshold < 1:
                raise ValueError("熔断阈值必须 >= 1")
        except (TypeError, ValueError) as exc:
            self._error(400, f"参数不合法：{exc}")
            return

        def change(pool: KeyPool) -> None:
            pool.strategy = strategy
            pool.failure_threshold = threshold
            pool.cooldown_tiers.update(tiers)

        self._mutate(change)
        self._send_json(200, self._state())


    def _probe(self, identifier: str) -> None:
        pool = KeyPool.load(self.pool_path)
        key = self._find(pool, identifier)
        if key is None:
            self._error(404, f"找不到渠道 {identifier}")
            return
        body = self._read_json() or {}
        model = str(body.get("model") or "") or None
        self._send_json(200, {"label": key.label, **probe_key(key, model, timeout=15.0)})

    def _fetch_models(self, identifier: str) -> None:
        """POST /api/keys/<id>/models：从上游拉一次模型清单，**只读不写**。

        结果回给面板勾选，绝不直接覆盖渠道的 models——上游清单动辄几百个
        模型（含 embedding/tts/内测），「对外暴露哪些」必须站长亲自决定，
        直接覆盖等于把决定权交给上游。出网走 providers 的助手（鉴权头
        形态/超时/UA 与服务商探测完全一致）。
        """
        pool = KeyPool.load(self.pool_path)
        key = self._find(pool, identifier)
        if key is None:
            self._error(404, f"找不到渠道 {identifier}")
            return
        if key.protocol not in (PROTOCOL_ANTHROPIC, PROTOCOL_OPENAI_CHAT, PROTOCOL_GEMINI_API):
            self._error(
                400,
                f"协议 {key.protocol} 不支持拉模型清单（直通/Responses 通道没有清单语义）",
            )
            return
        if not key.api_key:
            self._error(400, "该渠道没有保存 api_key，先补上再拉")
            return
        base = providers_module._norm_base(key.base_url)
        # base_url 可能带了版本段（…/v1、…/v1beta），也可能没带——与转发侧
        # _open 的补段规则保持一致，别把 URL 拼成 /v1/v1/models。
        versioned = re.search(r"/v\d+[a-z]*$", base, re.I)
        if key.protocol == PROTOCOL_GEMINI_API:
            url = base + ("/models" if versioned else "/v1beta/models")
            auth = "query"
        elif key.protocol == PROTOCOL_ANTHROPIC:
            url = base + ("/models" if versioned else "/v1/models")
            # anthropic 渠道可能配了 auth_mode=bearer（ANTHROPIC_AUTH_TOKEN 风格）
            auth = "bearer" if key.auth_mode == AUTH_MODE_BEARER else "x-api-key"
        else:
            url = base + ("/models" if versioned else "/v1/models")
            auth = "bearer"
        try:
            payload = providers_module._get(url, key.api_key, auth, timeout=15.0)
            models = providers_module._model_ids(payload)
        except providers_module.ProbeError as exc:
            self._error(502, f"拉取失败：{exc}")
            return
        if not models:
            self._error(502, "上游返回了空清单（路径或鉴权可能不对）")
            return
        current = set(key.models)
        self._send_json(200, {
            "label": key.label,
            "models": sorted(models),
            "in_use": sorted(m for m in models if m in current),
        })

    # -- 统一控制台：令牌 / 平台账号 / 请求 / 用量 / 审计 / 任务 ------------

    def _tokens_state(self) -> dict[str, Any]:
        return {
            "path": str(self.server.tokens_path),  # type: ignore[attr-defined]
            "tokens": TokenPool.load(self.server.tokens_path).stats()["tokens"],  # type: ignore[attr-defined]
        }

    # -- 接入策略（拉黑 / 优先队列） ----------------------------------------

    def _mutate_policy(self) -> None:
        """POST /api/policy：{kind, value, blocked?, priority?, note?, action}。

        action=set（默认）新增/更新；action=remove 移除。改完立即落盘，
        网关数据面按指纹热加载，下一请求即生效。
        """
        body = self._read_json() or {}
        kind = str(body.get("kind") or "")
        value = str(body.get("value") or "").strip()
        policy: PolicyStore = self.server.policy  # type: ignore[attr-defined]
        action = str(body.get("action") or "set")
        try:
            if action == "remove":
                if not policy.remove(kind, value):
                    self._error(404, f"策略里没有 {value}")
                    return
                audit_module.record(
                    "policy.remove", kind=kind, value=value,
                    path=self.server.audit_path,  # type: ignore[attr-defined]
                )
            else:
                entry = policy.set(
                    kind,
                    value,
                    blocked=body.get("blocked"),
                    priority=body.get("priority"),
                    note=str(body.get("note") or "") or None,
                )
                audit_module.record(
                    "policy.set", kind=kind, value=value,
                    blocked=entry.blocked, priority=entry.priority,
                    path=self.server.audit_path,  # type: ignore[attr-defined]
                )
        except PolicyError as exc:
            self._error(400, str(exc))
            return
        self._send_json(200, policy.state())

    # -- 用户 / 兑换码 / 计费规则 ------------------------------------------

    def _users_state(self) -> dict[str, Any]:
        pool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
        return {
            "path": str(self.server.users_path),  # type: ignore[attr-defined]
            "allow_register": pool.allow_register,
            "default_quota": pool.default_quota,
            "price_in_per_1k": pool.price_in_per_1k,
            "peak_hours": list(pool.peak_hours),
            "peak_multiplier": pool.peak_multiplier,
            "timezone": pool.timezone,
            "per_call": pool.per_call,
            "cache_read_ratio": pool.cache_read_ratio,
            "time_rules": pool.time_rules_raw,
            "price_out_per_1k": pool.price_out_per_1k,
            "groups": pool.groups,
            "peak_hours": sorted(getattr(pool, "peak_hours", set()) or set()),
            "peak_multiplier": getattr(pool, "peak_multiplier", 1.0),
            "users": [
                {
                    "user_id": u.user_id,
                    "username": u.username,
                    "role": u.role,
                    "enabled": u.enabled,
                    "quota": u.quota,
                    "used": u.used,
                    "group": u.group,
                    "note": u.note,
                    "scopes": list(getattr(u, "scopes", []) or []),
                    "extern_source": getattr(u, "extern_source", "") or "",
                    "extern_uid": getattr(u, "extern_uid", "") or "",
                }
                for u in pool.users
            ],
            "all_scopes": list(scope_module.ALL_SCOPES),
        }

    def _codes_state(self) -> dict[str, Any]:
        codes = self.server.redeem_store.list()  # type: ignore[attr-defined]
        return {"codes": [c.to_dict() for c in codes]}

    def _handle_users(self, method: str, parts: list[str]) -> None:
        users_path = self.server.users_path  # type: ignore[attr-defined]
        if len(parts) == 2:
            if method == "POST":
                body = self._read_json() or {}

                wanted_role = str(body.get("role") or "").strip()
                if wanted_role and wanted_role not in ("user", "vip", "admin"):
                    self._error(400, f"未知角色 {wanted_role}")
                    return
                if wanted_role == "admin" and self.role != "owner":
                    self._error(403, "只有站长可以授予管理员")
                    return
                wanted_scopes = [str(s) for s in (body.get("scopes") or [])]

                def add(pool: UserPool) -> None:
                    user = pool.register(
                        str(body.get("username") or ""), str(body.get("password") or "")
                    )
                    if wanted_role:
                        user.role = wanted_role
                    if wanted_scopes and self.role == "owner":
                        user.scopes = wanted_scopes
                    user.quota = int(body.get("quota") if body.get("quota") is not None else pool.default_quota)
                    if str(body.get("group") or "").strip():
                        user.group = str(body["group"]).strip()
                    if body.get("note"):
                        user.note = str(body["note"])

                try:
                    self._mutate_users(add)
                except UserError as exc:
                    self._error(409, str(exc))
                    return
                self._send_json(200, self._users_state())
                return
            if method == "PUT":
                body = self._read_json() or {}
                self._mutate_users(
                    lambda pool: _apply_user_settings(
                        pool, allow_register=body.get("allow_register"),
                        default_quota=body.get("default_quota"),
                        price_in=body.get("price_in_per_1k"),
                        price_out=body.get("price_out_per_1k"),
                        groups=body.get("groups"),
                        peak_hours=body.get("peak_hours"),
                        peak_multiplier=body.get("peak_multiplier"),
                        timezone=body.get("timezone"),
                        per_call=body.get("per_call"),
                        time_rules=body.get("time_rules"),
                        model_prices=body.get("model_prices"),
                    )
                )
                self._send_json(200, self._users_state())
                return
            self._error(405, "用 POST 建用户 / PUT 改计费设置")
            return
        if len(parts) != 3:
            self._error(404, f"未知路径 {self.path.split('?')[0]}")
            return
        target = parts[2]

        def _with_user(change) -> None:
            def inner(pool: UserPool) -> None:
                user = pool.get(target) or pool.find_by_name(target)
                if user is None:
                    raise UserError(f"找不到用户 {target}")
                change(user)

            self._mutate_users(inner)

        if method == "PUT":
            body = self._read_json() or {}
            changes = []
            # 密码强度与注册同一门槛（>=8）。不校验的话管理面能把别人密码重置成
            # "1"，等于绕过 UserPool.register 的约束。
            new_password = str(body.get("password") or "")
            if new_password and len(new_password) < 8:
                self._error(400, "密码至少 8 位")
                return

            if "role" in body:
                # 角色切换守卫：改自己会锁死管理面；把最后一个启用管理员
                # 降级等于自废武功——都要在完整池上先判定
                try:
                    _pool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
                    _target = _pool.get(target) or _pool.find_by_name(target)
                    new_role = str(body.get("role") or "").strip()
                    if new_role not in ("user", "vip", "admin"):
                        raise UserError("未知角色")
                    actor = str(getattr(self, "username", "") or "")
                    if actor and _target.username == actor and new_role != _target.role:
                        raise UserError("不能改自己的角色")
                    if _target.role == "admin" and new_role != "admin":
                        if self.role != "owner":
                            raise UserError("只有站长能改管理员的角色")
                        admins = [u for u in _pool.users
                                  if u.role == "admin" and u.enabled
                                  and u.username != _target.username]
                        if not admins:
                            raise UserError("站点至少要保留一个启用的管理员")
                except UserError as exc:
                    status = (403 if "只有站长" in str(exc)
                              else 400 if ("不能" in str(exc) or "至少要保留" in str(exc)
                                           or "未知角色" in str(exc))
                              else 404)
                    self._error(status, str(exc))
                    return

            if "enabled" in body and not body["enabled"]:
                # 停用守卫必须在**完整池**上判定（apply 只拿得到单个 user）
                try:
                    _pool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
                    _target = _pool.get(target) or _pool.find_by_name(target)
                except Exception:  # noqa: BLE001 - 读不到池就放行，让后续流程报错
                    _target = None
                try:
                    if _target is not None:
                        actor = str(getattr(self, "username", "") or "")
                        if actor and _target.username == actor:
                            raise UserError("不能停用自己的账号")
                        if _target.role == "admin":
                            if self.role != "owner":
                                raise UserError("只有站长能停用管理员账号")
                            admins = [u for u in _pool.users
                                      if u.role == "admin" and u.enabled
                                      and u.username != _target.username]
                            if not admins:
                                raise UserError("站点至少要保留一个启用的管理员")
                except UserError as exc:
                    status = (403 if "只有站长" in str(exc)
                              else 400 if ("不能" in str(exc) or "至少要保留" in str(exc))
                              else 404)
                    self._error(status, str(exc))
                    return
            def apply(user: User) -> None:
                if "enabled" in body:
                    user.enabled = bool(body["enabled"])
                    changes.append(f"enabled={user.enabled}")
                    if not user.enabled:
                        # 停用即吊销自建通行证：账号停了，票不能还能接入
                        try:
                            store = toip_module.TicketStore(self.server.toip_tickets_path)  # type: ignore[attr-defined]
                            toip_module.revoke_owner(store, user.user_id)
                        except Exception as exc:  # noqa: BLE001 - 清理失败不挡停用
                            self.log_error("吊销用户通行证失败：%r", exc)
                if body.get("quota") is not None:
                    user.quota = int(body["quota"])
                    changes.append(f"quota={user.quota}")
                if body.get("add_quota") is not None:
                    add = int(body["add_quota"])
                    user.quota = user.quota if user.quota < 0 else user.quota + add
                    changes.append(f"quota+={add}")
                if body.get("group"):
                    user.group = str(body["group"]).strip()
                    changes.append(f"group={user.group}")
                if new_password:
                    user.password_hash = hash_password(new_password)
                    changes.append("password=重置")
                if "role" in body:
                    if user.role != new_role:
                        user.role = new_role
                        changes.append(f"role={new_role}")
                        # 角色变化影响面板可见性：踢掉该账号所有会话，重新登录生效
                        sessions = self.server.sessions  # type: ignore[attr-defined]
                        for key in [k for k, v in sessions.items()
                                    if isinstance(v, dict) and v.get("user") == user.username]:
                            sessions.pop(key, None)
                if "scopes" in body:
                    # 逐项授权只对管理员有意义（admin/viewer 的默认集来自角色）；
                    # scope 名必须全在 ALL_SCOPES 里——拼错的名字悄悄无效比报错危险
                    if user.role != "admin":
                        raise UserError("逐项授权只适用于管理员账号")
                    wanted = [str(x).strip() for x in (body.get("scopes") or [])]
                    bad = [x for x in wanted if x not in scope_module.ALL_SCOPES]
                    if bad:
                        raise UserError(f"未知权限项：{', '.join(bad)}")
                    if len(set(wanted)) != len(wanted):
                        raise UserError("权限项重复")
                    user.scopes = sorted(set(wanted))
                    changes.append("scopes=" + ",".join(user.scopes) if user.scopes
                                   else "scopes=清空")
                    # 会话里缓存的是登录时的 scopes：改完立刻踢，重新登录生效
                    sessions = self.server.sessions  # type: ignore[attr-defined]
                    for key in [k for k, v in sessions.items()
                                if isinstance(v, dict) and v.get("user") == user.username]:
                        sessions.pop(key, None)

            try:
                _with_user(apply)
            except UserError as exc:
                status = (403 if "只有站长" in str(exc)
                          else 400 if ("不能" in str(exc) or "至少要保留" in str(exc)
                                       or "未知权限项" in str(exc) or "未知角色" in str(exc))
                          else 404)
                self._error(status, str(exc))
                return
            audit_module.record(
                "user.update", path=self.server.audit_path,  # type: ignore[attr-defined]
                user=target, changes=",".join(changes),
            )
            self._send_json(200, self._users_state())
            return
        if method == "DELETE":
            def remove(pool: UserPool) -> None:
                user = pool.get(target) or pool.find_by_name(target)
                if user is None:
                    raise UserError(f"找不到用户 {target}")
                actor = str(getattr(self, "username", "") or "")
                if actor and user.username == actor:
                    raise UserError("不能删除自己的账号——请让其他管理员操作，或改用令牌登录的站长账号")
                if user.role == "admin":
                    if self.role != "owner":
                        raise UserError("只有站长能删除管理员账号")
                    admins = [u for u in pool.users
                              if u.role == "admin" and u.username != user.username]
                    if not any(u.enabled for u in admins):
                        raise UserError("站点至少要保留一个启用的管理员")
                pool.users.remove(user)
                # 删号即吊销其自建通行证：不留「人已删、票还能接入」的孤儿
                try:
                    store = toip_module.TicketStore(self.server.toip_tickets_path)  # type: ignore[attr-defined]
                    toip_module.revoke_owner(store, user.user_id)
                except Exception as exc:  # noqa: BLE001 - 票据清理失败不该挡住删号
                    self.log_error("吊销用户通行证失败：%r", exc)

            try:
                self._mutate_users(remove)
            except UserError as exc:
                # 守卫类错误（不能删自己/最后一个管理员）与"找不到"的 404 分开
                status = (403 if "只有站长" in str(exc)
                          else 400 if ("不能" in str(exc) or "至少要保留" in str(exc))
                          else 404)
                self._error(status, str(exc))
                return
            audit_module.record(
                "user.remove", path=self.server.audit_path,  # type: ignore[attr-defined]
                user=target,
            )
            self._send_json(200, self._users_state())
            return
        self._error(405, f"{method} 不支持")

    def _mutate_users(self, change) -> None:
        users_path = self.server.users_path  # type: ignore[attr-defined]
        with self.server.user_lock:  # type: ignore[attr-defined]
            pool = UserPool.load(users_path)
            change(pool)
            pool.save(users_path)

    # -- 外部用户库：源配置 / 连通性测试 / 全量同步 -----------------------
    def _extern_dir(self) -> Any:
        """每次按路径新读一份：admin 与网关是两套进程模型，热加载靠文件指纹。"""
        return extern_module.ExternalDirectory(Path(self.server.extern_path))  # type: ignore[attr-defined]

    def _extern_state(self) -> dict[str, Any]:
        directory = self._extern_dir()
        pool = UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
        shadow = [u for u in pool.users if getattr(u, "extern_source", "")]
        return {
            "sources": [src.to_public() for src in directory.sources()],
            "status": directory.status(),
            "shadow_users": len(shadow),
            "modes": list(extern_module.MODES),
            "methods": list(extern_module.METHODS),
        }

    def _handle_extern(self, method: str, parts: list[str]) -> None:
        if parts == ["api", "extern"]:
            if method == "GET":
                self._send_json(200, self._extern_state())
                return
            if method == "POST":
                self._extern_save()
                return
            self._error(405, "外部用户库只支持 GET 查看 / POST 保存")
            return
        if len(parts) != 3:
            self._error(404, f"未知路径 {self.path.split('?')[0]}")
            return
        action = parts[2]
        if action == "test":
            if method != "POST":
                self._error(405, "测试连通性用 POST /api/extern/test")
                return
            self._extern_test()
            return
        if action == "sync":
            if method != "POST":
                self._error(405, "同步用 POST /api/extern/sync")
                return
            self._extern_sync()
            return
        if method == "DELETE":
            if not self._extern_dir().delete(action):
                self._error(404, f"找不到外部源 {action}")
                return
            audit_module.record(
                "extern.delete", path=self.server.audit_path,  # type: ignore[attr-defined]
                source=action,
            )
            self._send_json(200, self._extern_state())
            return
        self._error(405, f"{method} 不支持")

    def _extern_save(self) -> None:
        body = self._read_json() or {}
        directory = self._extern_dir()
        source_id = str(body.get("source_id") or "").strip()
        existing = directory.find(source_id) if source_id else None
        fields = {
            key: body[key]
            for key in body
            if key in extern_module.Source.__dataclass_fields__  # type: ignore[attr-defined]
        }
        if not existing:
            source_id = source_id or extern_module.new_source_id(str(body.get("label") or ""))
            fields["source_id"] = source_id
        # 出站凭据：面板不回显明文，所以「空 = 不改」；要清空得显式 send clear_auth
        if not str(fields.get("auth_value") or "").strip():
            fields.pop("auth_value", None)
            if body.get("clear_auth") and existing:
                fields["auth_value"] = ""
        try:
            merged = asdict(existing) if existing else {}
            merged.update(fields)
            merged["source_id"] = source_id
            source = extern_module.Source.from_dict(merged)
        except (extern_module.ExternalError, TypeError) as exc:
            self._error(400, str(exc))
            return
        directory.upsert(source)
        audit_module.record(
            "extern.save", path=self.server.audit_path,  # type: ignore[attr-defined]
            source=source.source_id, endpoint=source.endpoint, mode=source.mode,
        )
        self._send_json(200, self._extern_state())

    def _extern_test(self) -> None:
        body = self._read_json() or {}
        directory = self._extern_dir()
        source_id = str(body.get("source_id") or "").strip()
        source = directory.find(source_id)
        if source is None:
            self._error(404, f"找不到外部源 {source_id}")
            return
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")
        if not username or not password:
            self._error(400, "测试需要 username 与 password")
            return
        try:
            identity = directory.validate_one(source, username, password)
        except extern_module.ExternalRejected as exc:
            self._send_json(200, {"ok": True, "passed": False, "reason": str(exc)})
            return
        except extern_module.ExternalError as exc:
            self._error(502, f"外部源不可用：{exc}")
            return
        # 只回映射结果，不回密码；identity 里也没有密码
        self._send_json(200, {"ok": True, **identity.to_dict()})

    def _extern_sync(self) -> None:
        body = self._read_json() or {}
        directory = self._extern_dir()
        source_id = str(body.get("source_id") or "").strip()
        source = directory.find(source_id)
        if source is None:
            self._error(404, f"找不到外部源 {source_id}")
            return
        try:
            rows = directory.fetch_all(source)
        except extern_module.ExternalError as exc:
            self._error(502, f"拉取失败：{exc}")
            return
        if not rows:
            # 空列表通常意味着对方改坏了接口 / 分页没配全。照单执行会把
            # 全部影子账号停用（等于全员被踢），这种「沉默的大面积变更」
            # 必须由人确认，不能由一次返回决定。
            self._error(
                409,
                "对方返回的用户列表是空的，已跳过同步（避免误停用全部影子账号）；"
                "确认对方真的没有用户后，请手工处理",
            )
            return
        stats = {"total": len(rows), "created": 0, "updated": 0, "disabled": 0}

        def apply(pool: UserPool) -> None:
            seen: set[str] = set()
            for identity in rows:
                seen.add(identity.user_id)
                _user, created = user_module.ensure_extern_user(
                    pool,
                    source_id=source.source_id,
                    source_label=source.label,
                    extern_uid=identity.user_id,
                    name=identity.name,
                    group=identity.group,
                    quota=identity.quota,
                    enabled=identity.enabled,
                )
                stats["created" if created else "updated"] += 1
                if not identity.enabled:
                    stats["disabled"] += 1
            # 源里消失的影子账号只禁用、不删除：删掉会连本地用量与令牌归属一起丢
            for user in pool.users:
                if user.extern_source != source.source_id:
                    continue
                if user.extern_uid not in seen and user.enabled:
                    user.enabled = False
                    stats["disabled"] += 1

        self._mutate_users(apply)
        audit_module.record(
            "extern.sync", path=self.server.audit_path,  # type: ignore[attr-defined]
            source=source.source_id, **stats,
        )
        self._send_json(200, {"ok": True, "stats": stats, **self._extern_state()})

    def _handle_codes(self, method: str, parts: list[str]) -> None:
        if method == "POST" and len(parts) == 3 and parts[2] == "destroy":
            body = self._read_json() or {}
            codes = body.get("codes") or []
            if not isinstance(codes, list):
                self._error(400, "codes 必须是数组")
                return
            try:
                result = self.server.redeem_store.destroy(  # type: ignore[attr-defined]
                    [str(c) for c in codes],
                    include_used=bool(body.get("include_used")),
                    all_unused=bool(body.get("all_unused")),
                )
            except user_module.UserError as exc:
                self._error(400, str(exc))
                return
            audit_module.record(
                "codes.destroy", path=self.server.audit_path,  # type: ignore[attr-defined]
                removed=str(result["removed"]), refused=str(len(result["refused_used"])),
            )
            self._send_json(200, result)
            return

        if method == "POST" and len(parts) == 2:
            body = self._read_json() or {}
            try:
                count = max(1, min(100, int(body.get("count") or 1)))
                credits = max(1, int(body.get("credits") or 100))
            except (TypeError, ValueError):
                self._error(400, "count / credits 必须是正整数")
                return
            fresh = self.server.redeem_store.generate(count, credits)  # type: ignore[attr-defined]
            audit_module.record(
                "codes.generate", path=self.server.audit_path,  # type: ignore[attr-defined]
                count=count, credits=credits,
            )
            # 明文兑换码只此一次回给管理员
            self._send_json(200, {"codes": [c.to_dict() for c in fresh]})
            return
        self._error(405, "兑换码只支持 POST /api/codes 生成")

    def _handle_tokens(self, method: str, parts: list[str]) -> None:
        tokens_path = self.server.tokens_path  # type: ignore[attr-defined]
        if len(parts) == 2:
            if method != "POST":
                self._error(405, "发放令牌用 POST /api/tokens")
                return
            body = self._read_json()
            if body is None:
                return
            try:
                name = clean_token_name(body.get("name"))
            except TokenError as exc:
                self._error(400, str(exc))
                return
            models = [m.strip() for m in str(body.get("models_text") or "").split(",") if m.strip()]
            ip_allow = [
                x.strip() for x in re.split(r"[,\s]+", str(body.get("ip_text") or ""))
                if x.strip()
            ]
            scope = str(body.get("scope") or "normal")
            if scope not in ("normal", "test"):
                self._error(400, f"未知 scope {scope!r}，可选 normal / test")
                return
            try:
                rpm = max(0, int(body.get("rpm") or 0))
                quota_tokens = max(0, int(body.get("quota_tokens") or 0))
                daily = max(0, int(body.get("daily_requests") or 0))
                days = max(0, int(body.get("days") or 0))
            except (TypeError, ValueError):
                self._error(400, "rpm / daily_requests / days 必须是非负整数")
                return
            # 令牌绑定用户（users.py 体系）：绑定后该令牌的消费计入该用户余额。
            # 空串 = 无主设备令牌（现状默认）。给错了人就是计费事故，所以必须先验存在。
            user_id = str(body.get("user_id") or "").strip()
            if user_id and UserPool.load(self.server.users_path).get(user_id) is None:  # type: ignore[attr-defined]
                self._error(400, f"用户不存在：{user_id}")
                return
            secret = generate_token()
            pool = TokenPool.load(tokens_path)
            try:
                pool.add(
                    DownstreamToken(
                        token_id=str(uuid.uuid4()),
                        name=name,
                        token=secret,
                        models=tuple(models),
                        ip_allowlist=tuple(ip_allow),
                        scope=scope,
                        rpm=rpm,
                        quota_tokens=quota_tokens,
                        allow_self_query=bool(body.get("allow_self_query", True)),
                        allow_passthrough=bool(body.get("allow_passthrough")),
                        daily_requests=daily,
                        expires_at=(time.time() + days * 86400) if days > 0 else 0.0,
                        note=str(body.get("note") or ""),
                        group=str(body.get("group") or "default"),
                        channel_group=str(body.get("channel_group") or ""),
                        user_id=user_id,
                    )
                )
            except TokenError as exc:
                self._error(409, str(exc))
                return
            pool.save(tokens_path)
            audit_module.record(
                "token.add",
                path=self.server.audit_path,  # type: ignore[attr-defined]
                name=name,
                token_hint=key_hint(secret),
                models=models,
                ip_allowlist=ip_allow,
                scope=scope,
                rpm=rpm,
                daily_requests=daily,
            )
            # 明文只此一次：回给创建者，列表接口永远只有尾 4 位
            self._send_json(200, {"token": secret, "tokens": pool.stats()["tokens"]})
            return
        if len(parts) != 3:
            self._error(404, f"未知路径 {self.path.split('?')[0]}")
            return
        identifier = parts[2]
        pool = TokenPool.load(tokens_path)
        record = (
            pool.get(identifier)
            or pool.find_by_name(identifier)
            or next((t for t in pool.tokens if t.token == identifier), None)
        )
        if record is None:
            self._error(404, f"找不到令牌 {identifier}")
            return
        if method == "PUT":
            body = self._read_json() or {}
            changed = []
            if "enabled" in body:
                pool.set_enabled(record.token_id, bool(body["enabled"]))
                changed.append(f"enabled={bool(body['enabled'])}")
            # 限额/作用域可热改：写盘后网关令牌热加载立刻生效，不用重发令牌。
            if "rpm" in body:
                try:
                    record.rpm = max(0, int(body["rpm"] or 0))
                    changed.append(f"rpm={record.rpm}")
                except (TypeError, ValueError):
                    self._error(400, "rpm 必须是非负整数")
                    return
            if "daily_requests" in body:
                try:
                    record.daily_requests = max(0, int(body["daily_requests"] or 0))
                    changed.append(f"daily={record.daily_requests}")
                except (TypeError, ValueError):
                    self._error(400, "daily_requests 必须是非负整数")
                    return
            if "scope" in body:
                if body["scope"] not in ("normal", "test"):
                    self._error(400, "scope 只能是 normal / test")
                    return
                record.scope = str(body["scope"])
                changed.append(f"scope={record.scope}")
            if "channel_group" in body:
                # 渠道组：把该令牌的可见范围钉到某个上游组（空串 = 不限）。
                # 写盘后网关令牌热加载立刻生效——不用重发令牌，改完下一请求即受约束。
                record.channel_group = str(body["channel_group"] or "").strip()
                changed.append(f"channel_group={record.channel_group or '(不限)'}")
            if "group" in body:
                # 用户分组：决定下游倍率与模型可见性，同样热改。
                record.group = str(body["group"] or "").strip() or "default"
                changed.append(f"group={record.group}")
            if "user_id" in body:
                # 所属用户：改绑/解绑（空串 = 无主）。绑定后消费计入该用户余额，
                # 所以改绑前同样先验存在——写错 user_id 等于把账记到幽灵头上。
                wanted = str(body["user_id"] or "").strip()
                if wanted and UserPool.load(self.server.users_path).get(wanted) is None:  # type: ignore[attr-defined]
                    self._error(400, f"用户不存在：{wanted}")
                    return
                record.user_id = wanted
                changed.append(f"user_id={wanted or '(无主)'}")
            if "models_text" in body:
                # 模型白名单：空 = 不限；逗号分隔（与创建接口同形）。
                record.models = tuple(
                    m.strip() for m in str(body["models_text"] or "").split(",") if m.strip()
                )
                changed.append(f"models={','.join(record.models) or '(不限)'}")
            if "quota_tokens" in body:
                record.quota_tokens = max(0, int(body.get("quota_tokens") or 0))
                changed.append(f"quota_tokens={record.quota_tokens}")
            if "allow_self_query" in body:
                record.allow_self_query = bool(body.get("allow_self_query"))
                changed.append(f"allow_self_query={record.allow_self_query}")
            if "allow_passthrough" in body:
                record.allow_passthrough = bool(body.get("allow_passthrough"))
                changed.append(f"allow_passthrough={record.allow_passthrough}")
            if "ip_text" in body:
                # IP 白名单：一行一个，也认逗号分隔；空 = 不限（恢复全放行）。
                record.ip_allowlist = tuple(
                    x.strip()
                    for x in re.split(r"[,\s]+", str(body["ip_text"] or ""))
                    if x.strip()
                )
                changed.append(f"ip_allowlist={len(record.ip_allowlist)}条")
            if changed:
                pool.save(tokens_path)
                # 只动 enabled 时沿用历史事件名 token.toggle（既有审计/测试的契约）；
                # 带其它字段（限额/作用域/渠道组…）的改动才是 token.update。
                # 注意判据必须是「恰好只改了 enabled」——早先这里直接取 body["enabled"]，
                # 遇到不含 enabled 的更新（如只改 channel_group）会 KeyError 打成 500。
                is_toggle_only = "enabled" in body and changed == [
                    f"enabled={bool(body['enabled'])}"
                ]
                audit_module.record(
                    "token.toggle" if is_toggle_only else "token.update",
                    path=self.server.audit_path,  # type: ignore[attr-defined]
                    name=record.name,
                    changes=",".join(changed),
                )
            self._send_json(200, self._tokens_state())
            return
        if method == "DELETE":
            pool.remove(record.token_id)
            pool.save(tokens_path)
            audit_module.record(
                "token.remove",
                path=self.server.audit_path,  # type: ignore[attr-defined]
                name=record.name,
            )
            self._send_json(200, self._tokens_state())
            return
        self._error(405, f"{method} 不支持")


    def _logs_summary(self) -> dict[str, Any]:
        """日志聚合：RPM / TPM / 失败率 / 按模型与令牌的分布。

        与 /api/requests 的分工：那条给明细（逐笔查），这条给"现在多快、
        谁在占"。窗口默认 60 分钟，最多 24 小时。
        """
        query = parse_qs(urlsplit(self.path).query)
        try:
            minutes = min(max(int((query.get("minutes") or ["60"])[0]), 1), 1440)
        except ValueError:
            minutes = 60
        rows = reqlog_module.tail(self.server.requests_log_path,
                                  limit=min(50000, max(2000, minutes * 240)))  # type: ignore[attr-defined]
        return logstats.summarize(rows, minutes=minutes)

    def _requests_csv(self) -> None:
        """站长侧日志导出（明细）。与用户侧 /api/user/logs 的 CSV 同列，
        区别是不按令牌收窄——站长要的是全站明细。"""
        import csv as _csv
        import io as _io

        query = parse_qs(urlsplit(self.path).query)
        try:
            limit = min(int((query.get("limit") or ["5000"])[0] or 5000), 50000)
        except ValueError:
            limit = 5000
        rows = reqlog_module.tail(self.server.requests_log_path, limit=limit)  # type: ignore[attr-defined]
        token_filter = (query.get("token") or [""])[0]
        if token_filter:
            rows = [e for e in rows if e.get("token") == token_filter]

        buf = _io.StringIO()
        writer = _csv.writer(buf)
        writer.writerow(["时间", "令牌", "用户", "模型", "渠道", "结果", "流", "输入tokens",
                         "输出tokens", "缓存读", "耗时ms", "扣点", "上游成本", "备注"])
        for e in rows:
            writer.writerow([
                e.get("ts", ""), e.get("token", ""), e.get("user", ""), e.get("model", ""),
                e.get("channel", ""), "ok" if e.get("ok") else "fail",
                "stream" if e.get("stream") else "sync",
                e.get("tokens_in", 0), e.get("tokens_out", 0), e.get("cache_read", 0),
                e.get("ms", ""), e.get("cost", 0), e.get("upstream_cost", 0),
                str(e.get("reason") or "")[:200],
            ])
        payload = buf.getvalue().encode("utf-8-sig")   # BOM：Excel 直接双击不乱码
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="relayhub-logs.csv"')
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _requests_state(self) -> dict[str, Any]:
        query = parse_qs(urlsplit(self.path).query)
        limit = min(int((query.get("limit") or ["100"])[0] or 100), 2000)
        entries = reqlog_module.tail(self.server.requests_log_path, limit=limit * 4)  # type: ignore[attr-defined]
        token_filter = (query.get("token") or [""])[0]
        model_filter = (query.get("model") or [""])[0]
        ident_user_filter = (query.get("ident_user") or [""])[0]
        rid_filter = (query.get("req_id") or [""])[0].strip()
        if token_filter:
            entries = [e for e in entries if e.get("token") == token_filter]
        if model_filter:
            entries = [e for e in entries if e.get("model") == model_filter]
        if ident_user_filter:
            # 客户端身份过滤：用户名/设备号模糊匹配，排障「这个用户今天都发了什么」
            needle = ident_user_filter.lower()
            entries = [
                e for e in entries
                if needle in str(e.get("ident_user") or "").lower()
                or needle in str(e.get("ident_did") or "").lower()
                or needle in str(e.get("ident_dev") or "").lower()
            ]
        if rid_filter:
            # 请求 id 精确匹配：客户端贴着错误体里的 request_id 来对账
            entries = [e for e in entries if e.get("req_id") == rid_filter]
        return {"path": str(self.server.requests_log_path), "entries": entries[-limit:]}  # type: ignore[attr-defined]

    def _clients_state(self) -> dict[str, Any]:
        """客户端总览：把请求日志聚合成「谁、哪台设备、用了多少」的人话视图。

        来源判定：日志行带任一 ident_* 字段 = 客户端 App（客户端身份头）；
        否则 = 直连 API（第三方 SDK / curl）。聚合维度：App 按
        (令牌, 用户, 设备, 设备 ID)，直连按 (令牌, IP)——这样管理台
        一眼分清两类流量，再不用去原始请求表里翻。
        """
        entries = reqlog_module.tail(self.server.requests_log_path, limit=200_000)  # type: ignore[attr-defined]
        now = time.time()
        day_start = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        groups: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
        for e in entries:
            token_name = str(e.get("token") or "-")
            user = str(e.get("ident_user") or "")
            dev = str(e.get("ident_dev") or "")
            did = str(e.get("ident_did") or "")
            ip = str(e.get("ip") or "")
            is_app = bool(user or dev or did)
            key = (
                (token_name, user, dev, did, "")
                if is_app
                else (token_name, "", "", "", ip)
            )
            g = groups.get(key)
            if g is None:
                g = groups[key] = {
                    "source": "app" if is_app else "api",
                    "token": token_name,
                    "user": user,
                    "device": dev,
                    "device_id": did,
                    "ver": str(e.get("ident_ver") or ""),
                    "last_ip": ip,
                    "last_ts": 0.0,
                    "last_model": "",
                    "today": 0,
                    "total": 0,
                    "failed": 0,
                    "tokens_in": 0,
                    "tokens_out": 0,
                    "models": {},
                }
            ts = float(e.get("ts") or 0)
            g["total"] += 1
            if not e.get("ok"):
                g["failed"] += 1
            g["tokens_in"] += int(e.get("tokens_in") or 0)
            g["tokens_out"] += int(e.get("tokens_out") or 0)
            if ts >= day_start:
                g["today"] += 1
            if ts > g["last_ts"]:
                g["last_ts"] = ts
                g["last_model"] = str(e.get("model") or "")
                if ip:
                    g["last_ip"] = ip
            model = str(e.get("model") or "")
            if model:
                g["models"][model] = g["models"].get(model, 0) + 1
        clients: list[dict[str, Any]] = []
        for g in groups.values():
            g["online"] = bool(g["last_ts"] and now - g["last_ts"] <= 120)
            g["top_models"] = [
                m for m, _ in sorted(g["models"].items(), key=lambda kv: -kv[1])[:3]
            ]
            del g["models"]
            clients.append(g)
        clients.sort(key=lambda c: -c["last_ts"])
        app_devices = sum(1 for c in clients if c["source"] == "app")
        return {
            "clients": clients,
            "summary": {
                "app_devices": app_devices,
                "api_sources": len(clients) - app_devices,
                "online": sum(1 for c in clients if c["online"]),
                "today_requests": sum(c["today"] for c in clients),
                "app_requests_today": sum(
                    c["today"] for c in clients if c["source"] == "app"
                ),
            },
        }

    def _usage_state(self) -> dict[str, Any]:
        query = parse_qs(urlsplit(self.path).query)
        days = (query.get("days") or [None])[0]
        entries = reqlog_module.tail(self.server.requests_log_path, limit=200_000)  # type: ignore[attr-defined]
        if days:
            cutoff = time.time() - float(days) * 86400
            entries = [e for e in entries if float(e.get("ts") or 0) >= cutoff]
        summary = reqlog_module.summarize(entries)
        pool = KeyPool.load(self.pool_path)
        return {
            "days": days,
            "requests": summary,
            "channels": asdict(pool.totals()),
            "tokens": TokenPool.load(self.server.tokens_path).stats()["tokens"],  # type: ignore[attr-defined]
        }

    def _set_announcement(self) -> None:
        """发布/清除全站公告。text 为空即清除。"""
        body = self._read_json() or {}
        current = site_module.load_site(paths.site_path())
        site_module.save_site(
            paths.site_path(),
            current.name,
            announcement=str(body.get("text") or ""),
            announcement_until=int(body.get("until") or 0),
            announcement_level=str(body.get("level") or "info"),
            announcement_pinned=bool(body.get("pinned")),
        )
        audit_module.record("site.announcement", path=self.server.audit_path)  # type: ignore[attr-defined]
        self._send_json(200, _announcement_payload())

    def _update_install(self) -> None:
        """一键升级：下载→验签→（可选）安装。**验签不过一律 409，停在原地**。

        只给 owner：这会把新代码装到本机。admin 即便有 config:write 也不行。
        """
        if self.role != "owner":
            self._error(403, "只有站长可以执行升级")
            return
        body = self._read_json() or {}
        version = str(body.get("version") or "").strip()
        apply_now = bool(body.get("apply"))
        if not version:
            self._error(400, "缺少 version")
            return

        force = bool(body.get("force"))
        reason = str(body.get("reason") or "").strip()
        if force and len(reason) < 8:
            self._error(400, "强制跳过验签必须写明原因（至少 8 字），会记入审计")
            return

        cache = paths.audit_path().parent / "updates"
        staged = updater_module.stage(version, cache, force=force)
        if not staged["ok"]:
            audit_module.record(
                "update.rejected", path=self.server.audit_path,  # type: ignore[attr-defined]
                version=version, reason=staged["error"][:120],
            )
            self._error(409, f"校验未通过，已拒绝升级：{staged['error']}")
            return

        if not staged.get("verified", True):
            audit_module.record(
                "update.forced", path=self.server.audit_path,  # type: ignore[attr-defined]
                version=version, reason=reason, sha256=staged.get("sha256", ""),
            )

        result: dict[str, Any] = {
            "staged": staged,
            "applied": False,
            "verified": bool(staged.get("verified")),
            "warning": "" if staged.get("verified") else f"未通过验签：{staged.get('error', '')}",
        }
        if apply_now:
            result["install"] = updater_module.install(updater_module.default_python(), Path(staged["wheel"]))
            result["applied"] = bool(result["install"]["ok"])
            if result["applied"]:
                updater_module.record_install(cache, version, Path(staged["wheel"]), staged["sha256"])
                # 只写标记，由 keepalive 拉起新进程——服务内自杀会留下无人拉起的时间窗
                updater_module.request_restart(paths.audit_path().parent / "restart.flag", version)
                result["restart_pending"] = True
            audit_module.record(
                "update.applied", path=self.server.audit_path,  # type: ignore[attr-defined]
                version=version, ok=str(result["applied"]),
            )
        self._send_json(200, result)

    def _update_rollback(self) -> None:
        """退回上一版。装坏的唯一止损手段，所以只给 owner 且必须有历史。"""
        if self.role != "owner":
            self._error(403, "只有站长可以回滚")
            return
        cache = paths.audit_path().parent / "updates"
        previous = updater_module.previous_install(cache)
        if previous is None:
            self._error(409, "没有可回滚的上一版（历史不足或 wheel 已丢失）")
            return
        outcome = updater_module.install(updater_module.default_python(), Path(previous["wheel"]))
        audit_module.record(
            "update.rollback", path=self.server.audit_path,  # type: ignore[attr-defined]
            version=str(previous.get("version", "")), ok=str(outcome["ok"]),
        )
        if outcome["ok"]:
            updater_module.request_restart(
                paths.audit_path().parent / "restart.flag", str(previous.get("version", ""))
            )
        self._send_json(
            200 if outcome["ok"] else 500,
            {"rolled_back_to": previous.get("version", ""), "install": outcome, "restart_pending": outcome["ok"]},
        )

    def _export_bundle(self) -> None:
        """导出迁移包。口令走请求体，**不进 URL**（URL 会进日志与浏览器历史）。"""
        body = self._read_json() or {}
        include = bool(body.get("include_secrets"))
        password = str(body.get("password") or "")
        users_pool = user_module.UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
        token_pool = token_module.TokenPool.load(self.server.tokens_path)  # type: ignore[attr-defined]
        site_cfg = site_module.load_site(paths.site_path())
        pool_obj = KeyPool.load(self.pool_path)
        try:
            bundle = migrate_module.export_bundle(
                [u.to_dict() for u in users_pool.users],
                [tk.to_dict() for tk in token_pool.tokens],
                asdict(site_cfg),
                include_secrets=include,
                pool=[k.to_dict() for k in pool_obj.keys] if include else None,
                password=password,
            )
        except migrate_module.MigrateError as exc:
            self._error(400, str(exc))
            return
        audit_module.record(
            "migrate.export", path=self.server.audit_path,  # type: ignore[attr-defined]
            include_secrets=str(include),
        )
        self._send_json(200, bundle)

    def _import_bundle(self) -> None:
        body = self._read_json() or {}
        bundle = body.get("bundle")
        dry_run = bool(body.get("dry_run", True))     # 默认只预演，避免误一键覆盖
        problems = migrate_module.validate_bundle(bundle)
        if problems:
            self._error(400, "；".join(problems))
            return
        if bundle.get("include_secrets"):
            self._error(
                400,
                "带密钥的包不能直接导入：请用 CLI 在停机状态下导入，避免运行中替换上游 Key",
            )
            return
        users_path = self.server.users_path  # type: ignore[attr-defined]
        tokens_path = self.server.tokens_path  # type: ignore[attr-defined]
        users_pool = user_module.UserPool.load(users_path)
        token_pool = token_module.TokenPool.load(tokens_path)
        merged_users, skipped_users = migrate_module.merge_users(
            [u.to_dict() for u in users_pool.users], bundle.get("users") or []
        )
        merged_tokens, skipped_tokens = migrate_module.merge_tokens(
            [tk.to_dict() for tk in token_pool.tokens], bundle.get("tokens") or []
        )
        result = {
            "dry_run": dry_run,
            "users_added": len(merged_users) - len(users_pool.users),
            "tokens_added": len(merged_tokens) - len(token_pool.tokens),
            "skipped_users": skipped_users,
            "skipped_tokens": skipped_tokens,
        }
        if not dry_run:
            user_module.UserPool([user_module.User.from_dict(u) for u in merged_users]).save(users_path)
            token_module.TokenPool([token_module.DownstreamToken.from_dict(tk) for tk in merged_tokens]).save(tokens_path)
            audit_module.record(
                "migrate.import", path=self.server.audit_path,  # type: ignore[attr-defined]
                users=str(result["users_added"]), tokens=str(result["tokens_added"]),
            )
        self._send_json(200, result)

    def _oversell(self) -> dict[str, Any]:
        """超售/余额预警：纯计算，不联网、不起线程。"""
        pool = KeyPool.load(self.pool_path)
        credits = [k.credits for k in pool.keys]
        users_pool = user_module.UserPool.load(self.server.users_path)  # type: ignore[attr-defined]
        quotas = [u.quota for u in users_pool.users]
        points = []
        try:
            for entry in reqlog_module.tail(self.server.requests_path, limit=5000):  # type: ignore[attr-defined]
                cost = entry.get("cost") or entry.get("upstream_cost") or 0
                ts = entry.get("ts")
                if ts and cost and int(cost) > 0:
                    points.append((float(ts), float(cost)))
        except Exception:  # noqa: BLE001 - 日志读不到就按「无消耗数据」处理
            points = []
        warn_days = 3.0
        result = oversell_module.summarize(
            key_credits=credits, user_quotas=quotas, points=points, warn_days=warn_days
        )
        result["warn_days"] = warn_days
        result["note"] = "余额未知时不做预测；「oversold」= 已售出额度 − 上游余额"
        return result

    def _server_status(self) -> dict[str, Any]:
        data = serverstat_module.status(paths.relayhub_home(), self.server.started_at)  # type: ignore[attr-defined]
        data["pool_keys"] = len(KeyPool.load(self.pool_path).keys)
        # 版本对 admin 隐藏（与 /api/state 同一规则），owner 才看得见
        data["version"] = relayhub_version if self.role == "owner" else "hidden"
        return data

    def _deploy_check(self) -> dict[str, Any]:
        """部署体检：只读，不含任何凭据。给客户端判断「这台机器还缺什么」。"""
        home = paths.relayhub_home()
        flag = paths.audit_path().parent / "restart.flag"
        try:
            mode = oct(home.stat().st_mode)[-3:] if home.exists() else ""
        except OSError:
            mode = ""
        pending = None
        if flag.is_file():
            try:
                pending = json.loads(flag.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pending = {"unreadable": True}
        return {
            "version": relayhub_version,
            "api_compat": API_COMPAT,
            "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "executable": sys.executable,
            "home": str(home),
            "home_mode": mode,
            "pool_exists": self.pool_path.is_file(),
            "port": self.server.server_address[1],  # type: ignore[attr-defined]
            "restart_pending": pending,
            "cryptography": bool(importlib.util.find_spec("cryptography")),
        }

    def _security_state(self) -> dict[str, Any]:
        """安全公告 + 版本检查，结果缓存 6 小时（别每次刷新都打 GitHub/PyPI）。"""
        now = time.time()
        cache = getattr(self.server, "security_cache", None)
        if cache and now - cache.get("checked_at", 0) < 6 * 3600:
            return cache
        result = security_module.check(_version)
        self.server.security_cache = result  # type: ignore[attr-defined]
        return result

    def _plugin_costs(self, days: int = 7) -> dict[str, Any]:
        """按插件聚合 pluginlogs/<plugin>/<YYYYMMDD>.jsonl。

        日志里没有 cost 字段（只有 tokens_in/out），所以这里只出用量与健康度；
        成本由客户端或调用方用价格表折算，避免网关替上游定价。
        """
        home = getattr(self.server, "plugin_log_home", None)
        if home is None or not Path(home).is_dir():
            return {"ok": True, "plugins": [], "detail": "未配置 pluginlogs 目录"}

        cutoff = time.strftime("%Y%m%d", time.localtime(time.time() - days * 86400))
        rows: dict[str, dict[str, Any]] = {}
        for plugin_dir in sorted(Path(home).iterdir()):
            if not plugin_dir.is_dir():
                continue
            entry = rows.setdefault(
                plugin_dir.name,
                {"plugin": plugin_dir.name, "requests": 0, "failed": 0,
                 "tokens_in": 0, "tokens_out": 0, "latency_ms": 0.0, "version": ""},
            )
            for path in sorted(plugin_dir.glob("*.jsonl")):
                if path.stem < cutoff:
                    continue
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for line in lines:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    entry["requests"] += 1
                    if not rec.get("ok"):
                        entry["failed"] += 1
                    entry["tokens_in"] += int(rec.get("tokens_in") or 0)
                    entry["tokens_out"] += int(rec.get("tokens_out") or 0)
                    entry["latency_ms"] += float(rec.get("latency_ms") or 0)
                    if rec.get("plugin_version"):
                        entry["version"] = str(rec["plugin_version"])
        plugins = [r for r in rows.values() if r["requests"]]
        for r in plugins:
            r["avg_latency_ms"] = round(r["latency_ms"] / r["requests"], 1) if r["requests"] else 0.0
            r["latency_ms"] = round(r["latency_ms"], 1)
            r["fail_rate"] = round(r["failed"] / r["requests"] * 100, 1) if r["requests"] else 0.0
        plugins.sort(key=lambda r: r["tokens_in"] + r["tokens_out"], reverse=True)
        return {"ok": True, "days": days, "plugins": plugins}

    def _events_subscribe(self) -> "queue.Queue[str]":
        """注册一个订阅队列；超过上限返回 None（由调用方回 503）。"""
        server = self.server
        with server.events_lock:  # type: ignore[attr-defined]
            if len(server.events_subs) >= MAX_SSE_CLIENTS:  # type: ignore[attr-defined]
                return None
            box: queue.Queue[str] = queue.Queue(maxsize=64)
            server.events_subs.append(box)  # type: ignore[attr-defined]
        # 注意：**必须在锁外**启动，否则 _start_events_hub 再次抢同一把锁 → 死锁
        self._start_events_hub()
        return box

    def _start_events_hub(self) -> None:
        server = self.server
        with server.events_lock:  # type: ignore[attr-defined]
            if getattr(server, "events_thread", None) is not None:
                return
            thread = threading.Thread(
                target=_events_hub, args=(server,), name="rh-events-hub", daemon=True
            )
            server.events_thread = thread  # type: ignore[attr-defined]
            thread.start()

    def _events(self) -> None:
        """SSE：订阅单例广播器。**不在连接里读盘**——N 个客户端只读一次。"""
        nl = chr(10)
        box = self._events_subscribe()
        if box is None:
            self._error(503, "事件流连接数已达上限")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def emit(payload: dict[str, Any]) -> None:
            self.wfile.write(("data: " + json.dumps(payload, ensure_ascii=False) + nl + nl).encode())
            self.wfile.flush()

        try:
            self.wfile.write(
                ("data: " + json.dumps({"type": "hello", "api_compat": API_COMPAT}) + nl + nl).encode()
            )
            self.wfile.flush()
            idle = 0
            while idle < 60:                      # 2 分钟无事件则收线，客户端重连
                try:
                    payload = box.get(timeout=20)
                except queue.Empty:
                    self.wfile.write((": ping" + nl + nl).encode())
                    self.wfile.flush()
                    idle += 10
                    continue
                self.wfile.write(("data: " + payload + nl + nl).encode())
                self.wfile.flush()
                idle = 0
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            server = self.server
            with server.events_lock:  # type: ignore[attr-defined]
                if box in server.events_subs:  # type: ignore[attr-defined]
                    server.events_subs.remove(box)  # type: ignore[attr-defined]

    def _fingerprint_scan(self) -> None:
        """扫描各渠道的模型清单，比对上次指纹，返回变动（同名换后端/加删模型）。"""
        pool = KeyPool.load(self.pool_path)
        keys = getattr(pool, "keys", [])
        if callable(keys):
            keys = keys()
        targets = [
            {"key_id": k.key_id, "base_url": k.base_url, "api_key": k.api_key}
            for k in keys
        ]
        store = fingerprint_module.Store(self.pool_path.with_name("fingerprints.json"))
        results = fingerprint_module.scan(store, targets)
        store.save()
        notable = [r for r in results if r.get("added") or r.get("removed") or r.get("changed")]
        audit_module.record(
            "fingerprint.scan",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            count=str(len(results)),
        )
        self._send_json(200, {"ok": True, "results": results, "notable": notable})

    def _pricing(self) -> None:
        """拉上游 /api/pricing（new-api / relay-hub）并整理成模型×倍率×分组。"""
        body = self._read_json() or {}
        try:
            data = pricing_module.fetch(
                str(body.get("base_url") or "").strip(),
                str(body.get("api_key") or "").strip(),
            )
        except pricing_module.PricingError as exc:
            self._error(400, str(exc))
            return
        audit_module.record(
            "pricing.fetch",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            count=str(data.get("count") or 0),
        )
        self._send_json(200, data)

    def _probe_provider(self) -> None:
        """按服务商预设查模型/余额（管理面功能，仅管理员可用）。"""
        body = self._read_json() or {}
        try:
            result = providers_module.probe(
                str(body.get("provider") or ""),
                str(body.get("api_key") or ""),
                str(body.get("base_url") or "").strip() or None,
            )
        except providers_module.ProbeError as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self._error(400, f"{type(exc).__name__}: {exc}")
            return
        audit_module.record(
            "provider.probe",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            provider=str(result.get("provider") or ""),
        )
        self._send_json(200, result)

    def _newapi_probe(self) -> None:
        """查 new-api 站点的额度/用量/分组倍率（管理面功能，仅管理员可用）。"""
        body = self._read_json() or {}
        base_url = str(body.get("base_url") or "").strip()
        api_key = str(body.get("api_key") or "").strip()
        start = str(body.get("start_date") or "").strip() or None
        end = str(body.get("end_date") or "").strip() or None
        try:
            snap = newapi_module.snapshot(
                base_url, api_key, start_date=start, end_date=end
            )
        except newapi_module.NewApiError as exc:
            self._error(400, str(exc))
            return
        audit_module.record(
            "newapi.probe",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            base_url=snap.get("base_url"),
        )
        self._send_json(200, snap)

    def _newapi_cost(self) -> None:
        """按 X-Oneapi-Request-Id 查单次请求的精确消耗。"""
        body = self._read_json() or {}
        try:
            result = newapi_module.request_cost(
                str(body.get("base_url") or "").strip(),
                str(body.get("api_key") or "").strip(),
                str(body.get("request_id") or "").strip(),
            )
        except newapi_module.NewApiError as exc:
            self._error(400, str(exc))
            return
        audit_module.record(
            "newapi.cost",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            request_id=str(body.get("request_id") or "").strip(),
        )
        self._send_json(200, {"ok": True, "result": result})

    def _audit_export(self) -> None:
        """操作审计整文件下载（JSONL）。文件是 0600 明文，别转发到不可信的地方。"""
        from pathlib import Path
        path = getattr(self.server, "audit_path", None)
        if path is None or not Path(path).exists():
            self._error(404, "本站还没有审计文件")
            return
        raw = Path(path).read_bytes()
        filename = "relayhub-audit-%s.jsonl" % time.strftime("%Y%m%d-%H%M%S")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header(
            "Content-Disposition", 'attachment; filename="%s"' % filename)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _audit_state(self) -> dict[str, Any]:
        query = parse_qs(urlsplit(self.path).query)
        limit = min(int((query.get("limit") or ["100"])[0] or 100), 1000)
        return {
            "path": str(self.server.audit_path),  # type: ignore[attr-defined]
            "entries": audit_module.tail(self.server.audit_path, limit=limit),  # type: ignore[attr-defined]
        }

    def _plugins_state(self) -> dict[str, Any]:
        """插件日志总览：每个插件的接入事件 + 调用流水汇总 + 最近明细。

        `?plugin=<id>` 给单个插件的详情（接入事件、汇总、最近流水）；
        不带参数给全部插件的一行总览。管理台「插件」页就吃这一个接口。

        这里**只读**：清理走 `toip logs prune`，删目录走 `toip logs forget`
        （带 --yes）。插件日志是「某个插件来过」的证据，不该有一个能被
        误点的按钮把它删掉——删除必须是一次有意识的操作。
        """
        query = parse_qs(urlsplit(self.path).query)
        home = self.server.plugin_log_home  # type: ignore[attr-defined]
        plugin = (query.get("plugin") or [""])[0].strip()
        limit = min(int((query.get("limit") or ["50"])[0] or 50), 2000)
        if plugin:
            entries = pluginlogs_module.tail(home, plugin, limit=limit)
            return {
                "root": str(pluginlogs_module.root(home)),
                "plugin": plugin,
                "events": pluginlogs_module.events(home, plugin, limit=200),
                "summary": pluginlogs_module.summarize(
                    pluginlogs_module.tail(home, plugin, limit=200_000)
                ),
                "entries": entries,
            }
        return {
            "root": str(pluginlogs_module.root(home)),
            "plugins": pluginlogs_module.list_plugins(home),
            "retention_days": pluginlogs_module.DEFAULT_RETENTION_DAYS,
        }

    def _toip_state(self) -> dict[str, Any]:
        """TOIP 只读状态：站点身份 + 通行证清单 + 现行动态口令。

        **刻意不下发口令种子**：管理台是浏览器面，种子等于该站点的全部
        接入能力，它只该待在磁盘上的 toip.json 里。这里只给「当前口令」
        （30 秒后就过期，泄露面极小）和「还剩几秒」，够管理员核对与转告。
        签发/吊销通行证也刻意只走 CLI——那条路上登记口令只打印一次，
        不经浏览器、不进历史、不留缓存。
        """
        station = toip_module.load_station(self.server.toip_station_path)  # type: ignore[attr-defined]
        tickets = toip_module.TicketStore(self.server.toip_tickets_path).list()  # type: ignore[attr-defined]
        payload: dict[str, Any] = {
            "enabled": station is not None,
            "tickets": [
                {
                    "ticket_id": t.ticket_id,
                    "name": t.name,
                    "hint": t.ticket_hint,
                    "plugins": list(t.plugins),
                    "enabled": t.enabled,
                    "used_count": t.used_count,
                    "last_used": t.last_used,
                    "last_ip": t.last_ip,
                    "expires_at": t.expires_at,
                    "bound_token": bool(t.token_id),
                }
                for t in tickets
            ],
        }
        if station is not None:
            payload["station"] = {
                "station_id": station.station_id,
                "name": station.name,
                "base_url": station.base_url,
                "current_code": toip_module.totp_now(station.secret_bytes),
                "seconds_left": round(toip_module.totp_seconds_left(), 1),
                "period": int(toip_module.TOTP_STEP),
                "join_path": "/v1/toip/join",
                "station_path": "/v1/toip/station",
            }
        return payload

    def _toip_otpauth(self) -> dict[str, Any]:
        """管理员**主动**索取 otpauth:// 登记二维码（验证器 App 扫码用）。

        与 _toip_state 的「种子不下发浏览器」纪律并不冲突：那边是说不**顺手**
        下发；这里是管理员明确点了「显示扫码登记」——没有这个动作，任何验证器
        都无从扫码（种子只存在网关磁盘的 toip.json 里）。每次下发写一条审计
        （toip.otpauth_revealed），种子外泄可追溯；URI 本身不进日志、不进历史。

        二维码在服务端渲染成 PNG data-URI——但 `qrcode` 是**可选依赖**
        （pip install "hubrelay[qr]"）：没装就只回 otpauth URI，管理台降级
        显示明文链接，不逼所有部署装画图库。
        """
        station = toip_module.load_station(self.server.toip_station_path)  # type: ignore[attr-defined]
        if station is None:
            return {"enabled": False}
        uri = toip_module.otpauth_uri(station.secret, label=station.name)
        audit_module.record(
            "toip.otpauth_revealed",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            station_id=station.station_id,
        )
        payload: dict[str, Any] = {"enabled": True, "otpauth": uri, "label": station.name}
        try:
            import qrcode  # 可选依赖
        except ImportError:
            payload["qr"] = False
        else:
            import base64
            import io

            image = qrcode.make(uri, border=2)
            buffer = io.BytesIO()
            image.save(buffer, format="PNG")
            payload["qr"] = True
            payload["png"] = (
                "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")
            )
        return payload

    # ---- 邮件（SMTP）----

    # ---- 站间直通（危险功能，管理面单独标注）----

    # ---- 请求安全检测（默认关闭）----

    # ---- OCR / TTS / ASR / Files（原生单位计价）----

    # ---- 余额预警推送（WebSocket /ws/notify）----

    # ---- 告警推送通道（webhook / Bark / Gotify / 邮件）----

    # ---- 推荐计划（首充返利 + 人数阶梯）----

    def _referral_state(self) -> None:
        self._send_json(200, referral_module.load(paths.referral_path()).to_dict())

    def _update_referral(self) -> None:
        body = self._read_json()
        if body is None:
            return
        tiers = []
        for item in (body.get("tiers") or []):
            if isinstance(item, dict):
                try:
                    tiers.append(referral_module.Tier(int(item.get("count") or 0),
                                                      float(item.get("percent") or 0)))
                except (TypeError, ValueError):
                    continue
        if not tiers:
            self._error(400, "至少需要一档阶梯")
            return
        for tier in tiers:
            if tier.count < 1:
                self._error(400, "阶梯人数必须 >= 1")
                return
            if not 0 < tier.percent <= 0.5:
                self._error(400, "返利比例需在 (0, 50%] 之间——超过一半就是在送钱")
                return
        cfg = referral_module.ReferralConfig(
            enabled=bool(body.get("enabled")),
            tiers=sorted(tiers, key=lambda t: t.count),
            reward_cap=max(0, int(body.get("reward_cap") or 0)),
            note=str(body.get("note") or "")[:200],
        )
        referral_module.save(paths.referral_path(), cfg)
        audit_module.record("referral.save", path=paths.audit_path(),
                            enabled=cfg.enabled, tiers=[t.to_dict() for t in cfg.tiers])
        self._send_json(200, cfg.to_dict())

    def _notify_state(self) -> None:
        self._send_json(200, notify_module.public(notify_module.load(paths.notify_path())))

    def _update_notify(self) -> None:
        body = self._read_json()
        if body is None:
            return
        old = notify_module.load(paths.notify_path())
        old_by_name = {c.name: c for c in old.channels}
        channels = []
        for raw in (body.get("channels") or []):
            if not isinstance(raw, dict):
                continue
            channel = notify_module.Channel.from_dict(raw)
            # 密钥留空 = 不改（管理面拿到的是打码值，不能原样写回）
            merged = dict(old_by_name[channel.name].cfg) if channel.name in old_by_name else {}
            for key, value in channel.cfg.items():
                if key in notify_module.SECRET_KEYS and (value is None or value == ""):
                    continue
                merged[key] = value
            channel.cfg = merged
            channels.append(channel)
        cfg = notify_module.NotifyConfig(
            enabled=bool(body.get("enabled")),
            timeout=min(30.0, max(2.0, float(body.get("timeout") or old.timeout))),
            channels=channels,
        )
        if cfg.enabled and not channels:
            self._error(400, "启用推送前至少要配一个通道")
            return
        notify_module.save(paths.notify_path(), cfg)
        audit_module.record("notify.save", path=paths.audit_path(),
                            enabled=cfg.enabled, channels=[c.kind for c in channels])
        self._send_json(200, notify_module.public(cfg))

    def _test_notify(self) -> None:
        body = self._read_json() or {}
        cfg = notify_module.load(paths.notify_path())
        if not cfg.channels:
            self._error(400, "还没有配置通道")
            return
        event = notify_module.render_event("quota_low", "test-token", 120, 1000)
        event["text"] = "这是一条测试推送：relay-hub 告警通道连通性检查"
        results = notify_module.dispatch(cfg, event, only=str(body.get("kind") or ""))
        self._send_json(200, {"results": results})

    def _alerts_state(self) -> None:
        cfg = alerts_module.load(paths.alerts_path())
        self._send_json(200, alerts_module.public(cfg))

    def _update_alerts(self) -> None:
        body = self._read_json()
        if body is None:
            return
        old = alerts_module.load(paths.alerts_path())
        cfg = alerts_module.AlertsConfig(
            enabled=bool(body.get("enabled")),
            low_ratio=float(body.get("low_ratio") or old.low_ratio),
            critical_ratio=float(body.get("critical_ratio") or old.critical_ratio),
            min_interval=float(body.get("min_interval") or old.min_interval),
        )
        if cfg.critical_ratio >= cfg.low_ratio:
            self._error(400, "critical_ratio 必须小于 low_ratio，否则低额度提醒永远不触发")
            return
        alerts_module.save(paths.alerts_path(), cfg)
        audit_module.record("alerts.save", path=paths.audit_path(),
                            enabled=cfg.enabled, low=cfg.low_ratio, critical=cfg.critical_ratio)
        self._send_json(200, alerts_module.public(cfg))

    def _tools_state(self) -> None:
        cfg = tools_module.load(paths.tools_path())
        self._send_json(200, tools_module.public(cfg))

    def _update_tools(self) -> None:
        body = self._read_json()
        if body is None:
            return
        old = tools_module.load(paths.tools_path())
        pricing = body.get("pricing") or {}
        cfg = tools_module.ToolsConfig(
            enabled=bool(body.get("enabled")),
            base_url=str(body.get("base_url") or "").strip().rstrip("/"),
            api_key=str(body.get("api_key") or "") or old.api_key,
            timeout=min(900.0, max(10.0, float(body.get("timeout") or 300.0))),
            kinds=tuple(k for k in (body.get("kinds") or tools_module.KINDS)
                        if k in tools_module.KINDS),
            pricing=tools_module.ToolPricing(
                ocr_per_page=float(pricing.get("ocr_per_page") or 0.0015),
                tts_per_1k_chars=float(pricing.get("tts_per_1k_chars") or 0.3),
                asr_per_second=float(pricing.get("asr_per_second") or 0.00022),
                quota_per_yuan=float(pricing.get("quota_per_yuan") or 1000.0),
            ),
        )
        if cfg.enabled and not cfg.base_url.startswith(("http://", "https://")):
            self._error(400, "启用前需要填写 http(s) 上游地址")
            return
        tools_module.save(paths.tools_path(), cfg)
        audit_module.record("tools.save", path=paths.audit_path(),
                            enabled=cfg.enabled, base_url=cfg.base_url,
                            kinds=list(cfg.kinds))
        self._send_json(200, tools_module.public(cfg))

    def _guard_state(self) -> None:
        cfg = guard_module.load(paths.guard_path())
        self._send_json(200, guard_module.public(cfg))

    def _update_guard(self) -> None:
        body = self._read_json()
        if body is None:
            return
        old = guard_module.load(paths.guard_path())
        rules = []
        for idx, raw in enumerate(body.get("rules") or []):
            if isinstance(raw, str):
                # 一行一条：`正则 => 说明`；没有说明就用规则本身当理由
                text = raw.strip()
                if not text:
                    continue
                pattern, _, reason = text.partition("=>")
                raw = {"pattern": pattern.strip(), "reason": reason.strip(),
                       "rule_id": f"r{idx + 1}"}
            rules.append(raw)
        cfg = guard_module.GuardConfig(
            enabled=bool(body.get("enabled")),
            action="flag" if str(body.get("action")) == "flag" else "block",
            rules=guard_module.clean_rules(rules),
            model_enabled=bool(body.get("model_enabled")),
            model_endpoint=str(body.get("model_endpoint") or "").strip(),
            model_key=str(body.get("model_key") or "") or old.model_key,
            model_name=str(body.get("model_name") or "").strip(),
            model_timeout=min(15.0, max(0.5, float(body.get("model_timeout") or 3.0))),
            model_fail_open=bool(body.get("model_fail_open", True)),
            models=tuple(str(m).strip() for m in (body.get("models") or []) if str(m).strip()),
        )
        if cfg.model_enabled and not cfg.model_endpoint:
            self._error(400, "启用模型判定需要填接口地址")
            return
        if cfg.model_endpoint and not cfg.model_endpoint.startswith(("http://", "https://")):
            self._error(400, "模型判定接口必须是 http(s) 地址")
            return
        guard_module.save(paths.guard_path(), cfg)
        audit_module.record("guard.save", path=self.server.audit_path,
                            enabled=cfg.enabled, rules=len(cfg.rules),
                            model_enabled=cfg.model_enabled)
        self._send_json(200, guard_module.public(cfg))

    def _peer_state(self) -> None:
        """配对站点清单。**只回状态，不回令牌**。

        直通是"把本站当别人的出口"，风险与普通渠道不同：对端发来的任意
        chat 请求都会落到本地上游。管理面必须显式标注，不能混在渠道列表里。
        """
        store = peer_module.PeerStore(paths.peer_path())
        peers = [p.public() for p in store.list()]
        self._send_json(200, {
            "ok": True,
            "danger": True,
            "warning": ("站间直通会把本站当作对端的出口使用：对端可向本地上游发请求，"
                        "流量与内容责任在本站。仅在双方互信的小范围启用；"
                        "下游令牌无法调用该端点，调用方必须持有配对令牌。"),
            "peers": peers,
            "enabled": any(p["enabled"] for p in peers),
        })

    def _mail_state(self) -> None:
        cfg = mailer_module.load_config(paths.mail_path())
        self._send_json(200, cfg.public())

    def _update_mail(self) -> None:
        body = self._read_json()
        if body is None:
            return
        old = mailer_module.load_config(paths.mail_path())
        cfg = mailer_module.MailConfig(
            enabled=bool(body.get("enabled", old.enabled)),
            host=str(body.get("host") or "").strip(),
            port=int(body.get("port") or 465),
            user=str(body.get("user") or "").strip(),
            # 空 = 不改密码（界面上永远不回显，避免误清空）
            password=str(body.get("password") or "") or old.password,
            sender=str(body.get("sender") or "").strip(),
            tls=str(body.get("tls") or "ssl").lower(),
            allowed_domains=mailer_module.clean_domains(body.get("allowed_domains") or []),
        )
        if cfg.port < 1 or cfg.port > 65535:
            self._error(400, "端口不合法")
            return
        if cfg.tls not in ("ssl", "starttls", "none"):
            self._error(400, "加密方式只能是 ssl / starttls / none")
            return
        if cfg.enabled and not cfg.ready:
            self._error(400, "启用邮件需要填服务器、发件地址，并选择加密方式")
            return
        mailer_module.save_config(paths.mail_path(), cfg)
        audit_module.record("mail.save", path=self.server.audit_path, enabled=cfg.enabled,
                            host=cfg.host, sender=cfg.sender)
        self._send_json(200, cfg.public())

    def _test_mail(self) -> None:
        body = self._read_json()
        if body is None:
            return
        to = mailer_module.clean_email(body.get("to"))
        if not to:
            self._error(400, "收件地址格式不正确")
            return
        cfg = mailer_module.load_config(paths.mail_path())
        try:
            mailer_module.send_code(cfg, to, "123456", "test")
        except mailer_module.MailNotConfigured as exc:
            self._error(503, str(exc))
            return
        except mailer_module.MailError as exc:
            self._error(502, str(exc))
            return
        audit_module.record("mail.test", path=self.server.audit_path, to=to)
        self._send_json(200, {"ok": True, "to": to})

    def _webui_state(self) -> dict[str, Any]:
        """外观配置回读：文件不存在/损坏一律回空表（前端显示默认值）。"""
        try:
            raw = json.loads(paths.webui_theme_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"bg_color": "", "bg_image": "", "bg_image_mobile": ""}
        return {
            "bg_color": str(raw.get("bg_color") or ""),
            "bg_image": str(raw.get("bg_image") or ""),
            "bg_image_mobile": str(raw.get("bg_image_mobile") or ""),
            "bg_images": wallpaper_module.clean_images(raw.get("bg_images") or []),
            "bg_mode": str(raw.get("bg_mode") or "static"),
            "bg_rotate_seconds": wallpaper_module.clamp_seconds(raw.get("bg_rotate_seconds")),
            "bg_api_url": wallpaper_module.clean_api_url(
                raw.get("bg_api_url") or "", allow_http=bool(raw.get("bg_api_allow_http"))
            ),
            "bg_api_allow_http": bool(raw.get("bg_api_allow_http")),
            "bg_fit": str(raw.get("bg_fit") or "cover"),
            "bg_opacity": wallpaper_module.normalize(raw).get("opacity", 1.0),
        }

    def _update_webui(self) -> None:
        body = self._read_json()
        if body is None:
            return
        color = str(body.get("bg_color") or "").strip()
        image = str(body.get("bg_image") or "").strip()
        mobile_image = str(body.get("bg_image_mobile") or "").strip()
        if color and not WEBUI_COLOR_RE.match(color):
            self._error(400, "背景色必须是 #RGB / #RRGGBB / #RRGGBBAA 十六进制")
            return
        if image and not _webui_image_ok(image):
            self._error(400, "背景图必须是 http(s):// 图片地址（不含空格与引号）")
            return
        if mobile_image and not _webui_image_ok(mobile_image):
            self._error(400, "移动端背景图必须是 http(s):// 图片地址（不含空格与引号）")
            return
        images = wallpaper_module.clean_images(body.get("bg_images") or [])
        mode = str(body.get("bg_mode") or "static").strip().lower()
        if mode not in wallpaper_module.MODES:
            self._error(400, "壁纸模式只能是 static / rotate / api")
            return
        allow_http = bool(body.get("bg_api_allow_http"))
        api_url = wallpaper_module.clean_api_url(body.get("bg_api_url") or "", allow_http=allow_http)
        if str(body.get("bg_api_url") or "").strip() and not api_url:
            self._error(400, "壁纸 API 必须是 https 地址")
            return
        if mode == "rotate" and len(images) < 2:
            self._error(400, "轮换模式至少需要两张壁纸")
            return
        if mode == "api" and not api_url:
            self._error(400, "API 模式必须填壁纸接口地址（https）")
            return
        fit = str(body.get("bg_fit") or "cover").strip().lower()
        if fit not in ("cover", "contain"):
            self._error(400, "壁纸填充方式只能是 cover / contain")
            return
        try:
            opacity = float(body.get("bg_opacity", 1.0) or 1.0)
        except (TypeError, ValueError):
            self._error(400, "背景透明度必须是 0.05~1 之间的数字")
            return
        if not 0.05 <= opacity <= 1.0:
            self._error(400, "背景透明度必须在 0.05~1 之间")
            return
        payload = {
            "bg_opacity": round(opacity, 2),
            "bg_color": color,
            "bg_fit": fit,
            "bg_image": image,
            "bg_image_mobile": mobile_image,
            "bg_images": images,
            "bg_mode": mode,
            "bg_rotate_seconds": wallpaper_module.clamp_seconds(body.get("bg_rotate_seconds")),
            "bg_api_url": api_url,
            "bg_api_allow_http": allow_http,
            "bg_api_key": wallpaper_module.clean_api_key(body.get("bg_api_key") or ""),
            "bg_api_header": str(body.get("bg_api_header") or "Authorization").strip() or "Authorization",
            "updated_at": round(time.time(), 3),
        }
        atomicio.write_json_atomic(paths.webui_theme_path(), payload)
        audit_module.record(
            "webui.theme_updated",
            path=self.server.audit_path,  # type: ignore[attr-defined]
            bg_color=bool(color), bg_image=bool(image),
        )
        self._send_json(200, {k: v for k, v in payload.items() if k != "updated_at"})



def _announcement_payload() -> dict[str, Any]:
    cfg = site_module.load_site(paths.site_path())
    active = site_module.announcement_active(cfg)
    return {
        "text": cfg.announcement if active else "",
        "level": cfg.announcement_level,
        "until": cfg.announcement_until,
        "pinned": cfg.announcement_pinned,
    }


MAX_SSE_CLIENTS = 16


def _events_hub(server: object) -> None:
    """单例：每 2 秒读一次号池，把变化广播给所有订阅者。"""
    prev_mode: dict[str, str] | None = None
    last_stamp = ""
    while True:
        time.sleep(2)
        try:
            pool = KeyPool.load(server.pool_path)  # type: ignore[attr-defined]
            stamp = str(server.pool_path.stat().st_mtime_ns)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            continue
        events: list[dict[str, Any]] = []
        if stamp != last_stamp:
            last_stamp = stamp
            events.append({"type": "state.changed", "ts": int(time.time())})
        cooling = {
            key.key_id: key.cooldown_tier
            for key in getattr(pool, "keys", [])
            if getattr(key, "cooldown_tier", "")
        }
        if prev_mode is not None:
            for key_id, tier in cooling.items():
                if key_id not in prev_mode:
                    events.append({"type": "channel.cooldown", "id": key_id, "tier": tier})
            for key_id in prev_mode:
                if key_id not in cooling:
                    events.append({"type": "channel.recovered", "id": key_id})
        prev_mode = cooling
        if not events:
            continue
        with server.events_lock:  # type: ignore[attr-defined]
            subs = list(server.events_subs)  # type: ignore[attr-defined]
        for payload in events:
            text = json.dumps(payload, ensure_ascii=False)
            for box in subs:
                try:
                    box.put_nowait(text)
                except queue.Full:
                    try:
                        box.get_nowait()      # 丢最旧的，保最新
                        box.put_nowait(text)
                    except queue.Empty:
                        pass


class AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: tuple[str, int]) -> None:
        """客户端半途掐连接（预览器/探活脚本常见）只值得一行日志，不值得整段堆栈刷屏。"""
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            if getattr(self, "verbose", False):
                self.log_message("客户端断开 %s: %r", client_address, exc)
            return
        super().handle_error(request, client_address)

    def __init__(
        self,
        address: tuple[str, int],
        pool_path: Path,
        token: str | None = None,
        totp_secret: str = "",
        verbose: bool = False,
        audit_path: Path | None = None,
        tokens_path: Path | None = None,
        requests_log_path: Path | None = None,
        users_path: Path | None = None,
        extern_path: Path | None = None,
        plugin_log_home: Path | None = None,
        toip_station_path: Path | None = None,
        toip_tickets_path: Path | None = None,
    ) -> None:
        # 绑非回环地址却不要凭证 = 把号池管理面挂到内网上，先拦下来。
        if not is_loopback(address[0]) and not token:
            raise ValueError(
                f"绑定非回环地址 {address[0]} 时必须给 --token："
                "否则号池管理面等于对内网完全开放（能改上游凭证）。"
            )
        super().__init__(address, AdminHandler)
        self.pool_path = Path(pool_path)
        self.token = token
        self.started_at = time.time()
        # SSE 单例广播器状态
        self.events_lock = threading.Lock()
        self.events_subs: list[queue.Queue[str]] = []
        self.events_thread: threading.Thread | None = None
        # TOTP 动态密码（RFC 6238，base32 密钥）：非空时登录须提供
        # 「token:6位动态码」。管理面可以动态，用户密码永远静态（防锁死）。
        self.totp_secret = (totp_secret or "").strip()
        self.verbose = verbose
        self.audit_path = audit_path or paths.audit_path()
        # 统一控制台的数据面：令牌 / 请求明细（默认走标准数据根）
        self.tokens_path = tokens_path or paths.tokens_path()
        self.requests_log_path = requests_log_path or paths.requests_log_path()
        # 插件日志根：与数据面同一份（按插件分目录），控制台只读它。
        self.plugin_log_home = plugin_log_home or paths.relayhub_home()
        # TOIP 站点身份与通行证：控制台只读展示（签发/吊销走 CLI）。
        self.toip_station_path = toip_station_path or paths.toip_station_path()
        self.toip_tickets_path = toip_tickets_path or paths.toip_tickets_path()
        # 接入策略（IP/设备 拉黑与优先名单）：与网关数据面共享同一文件，
        # 控制台改完网关下一请求即生效（PolicyStore 指纹热加载）
        self.policy = PolicyStore(paths.policy_path())
        # 用户体系（公网用户/额度/兑换码）。users.json 不存在 = 未开放注册的空池。
        # 可注入：令牌绑定 user_id 的校验、用户清单都读它（测试要隔离到 tmp）。
        self.users_path = users_path or paths.users_path()
        # 外部用户库源配置（只读取展示与编辑；登录链路的校验在网关侧）。
        self.extern_path = extern_path or paths.extern_users_path()
        self.redeem_store = RedeemStore(paths.redeem_codes_path())
        self.user_lock = threading.Lock()
        # 登录会话表（内存态）：重启即全体下线——对管理面是特性不是缺陷
        self.sessions: dict[str, float] = {}
        self.session_lock = threading.Lock()

    def _token_ok(self, supplied: str) -> bool:
        """静态比对；启用 TOTP 后要求 `token:6位动态码`，±1 步容错。"""
        if not self.totp_secret:
            return hmac.compare_digest(supplied, self.token or "")
        base, _, code = supplied.partition(":")
        if not code or not hmac.compare_digest(base, self.token or ""):
            return False
        if self._totp_verify(code):
            return True
        # 手机丢了/时钟坏了：恢复码一次性核销（只存哈希，用完即废）
        return self._recovery().consume(code)

    def _recovery(self) -> Any:
        return totpauth_module.Store(paths.recovery_path())

    def _totp_verify(self, code: str, *, window: int = 1) -> bool:
        import base64 as _b64

        from .toip import totp_at

        try:
            secret = _b64.b32decode(self.totp_secret, casefold=True)
        except Exception:
            return False
        now = time.time()
        for drift in range(-window, window + 1):
            if hmac.compare_digest(totp_at(secret, at=now + drift * 30), code):
                return True
        return False

    @property
    def url(self) -> str:
        host, port = self.server_address[0], self.server_address[1]
        return f"http://{host}:{port}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="relayhub.gateway admin",
        description="号池管理面（本地网页，独立进程 + 独立端口）",
    )
    parser.add_argument("--pool", type=Path, default=None, help="号池文件（默认与网关同一个）")
    parser.add_argument(
        "--tokens", type=Path, default=None, dest="tokens",
        help="令牌文件（与 serve 保持一致；默认 %%LOCALAPPDATA%%/relay-hub/tokens.json）",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8801)
    parser.add_argument(
        "--token",
        default=None,
        help="管理面凭证；绑非回环地址时必填。页面用 ?token=… 打开",
    )
    parser.add_argument(
        "--totp-secret",
        default="",
        help="base32 TOTP 密钥；设置后登录须「token:6位动态码」（认证器 App 生成）",
    )
    parser.add_argument("--open", action="store_true", dest="open_browser", help="启动后自动打开浏览器")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    pool_path = args.pool or paths.pool_path()
    if not pool_path.is_file():
        # 先建一个空的，免得第一眼看到的是 500
        KeyPool([]).save(pool_path)

    try:
        server = AdminServer(
            (args.host, args.port), pool_path, args.token,
            totp_secret=args.totp_secret, verbose=args.verbose,
            tokens_path=args.tokens,
        )
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    suffix = f"?token={args.token}" if args.token else ""
    url = f"{server.url}/{suffix}"
    print(f"号池管理面：{url}")
    print(f"号池文件：{pool_path}")
    print("改完即写盘；网关侧会热加载，不用重启、不掐断客户端。Ctrl+C 停止。")
    if args.open_browser:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


PAGE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__SITE__ · 控制台</title><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%232563eb'/%3E%3Cpath d='M9 23V9h5l9 9v5h-5l-9-9v9z' fill='%23fff'/%3E%3C/svg%3E">
<style>
:root{
  --bg:#f6f7f9; --panel:#ffffff; --fg:#111827; --muted:#6b7280; --line:#e5e7eb;
  --accent:#2563eb; --accent-soft:#eff4ff;
  --ok:#16815a; --ok-soft:#e8f6ef; --warn:#b5770a; --warn-soft:#fdf3e2;
  --bad:#c0392b; --bad-soft:#fdeceb;
  --r-sm:6px; --r-md:8px; --r-lg:12px; --ctl:34px;
}
@media(prefers-color-scheme:dark){
  :root{--bg:#101113;--panel:#17181b;--fg:#e8e8ea;--muted:#9aa1ab;--line:#2a2c30;
    --accent:#5b8def;--accent-soft:#1a2333;--ok:#3fae83;--ok-soft:#12261f;
    --warn:#d79a2b;--warn-soft:#2a2113;--bad:#e06c5f;--bad-soft:#2b1817;}
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:13.5px/1.6 system-ui,"Segoe UI","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased}
.wrap{max-width:1320px;margin:0 auto;padding:20px 22px 56px;display:grid;
  grid-template-columns:200px minmax(0,1fr);column-gap:18px;align-items:start}
header{grid-column:1/-1;display:flex;align-items:center;gap:12px;flex-wrap:wrap;
  margin-bottom:16px}
h1{font-size:16px;font-weight:600;letter-spacing:.2px;margin:0}
h2{font-size:13.5px;font-weight:600;margin:0 0 10px;letter-spacing:.2px}
h3{font-size:13px;font-weight:600;margin:14px 0 8px;letter-spacing:.2px}
.meta{color:var(--muted);font-size:11.5px;font-family:ui-monospace,Consolas,monospace}
.spacer{flex:1}
.pane{grid-column:2;grid-row:2;min-width:0;display:none}
#tabs{grid-column:1;grid-row:2;display:flex;flex-direction:column;gap:2px;
  position:sticky;top:16px;height:max-content;padding:6px;border:1px solid var(--line);
  border-radius:var(--r-lg);background:var(--panel)}
#tabs button{width:100%;height:32px;padding:0 10px;border-radius:var(--r-md);
  font-size:13px;text-align:left;background:transparent;border:1px solid transparent;
  color:var(--muted);display:flex;align-items:center;gap:8px;
  transition:background .12s,color .12s}
#tabs button:hover{background:var(--line);color:var(--fg);opacity:1;filter:none}
#tabs button.active{background:var(--accent-soft);color:var(--accent);font-weight:600;
  border-color:transparent}
.nav-group{font-size:11px;font-weight:600;letter-spacing:.06em;color:var(--muted);
  padding:10px 10px 4px;user-select:none}
.nav-group:first-child{padding-top:4px}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;flex:0 0 auto;
  background:var(--muted)}
.dot.ok,.dot.on{background:var(--ok)}
.dot.warn{background:var(--warn)}
.dot.bad{background:var(--bad)}
.dot.off{background:var(--line)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--r-lg);
  padding:16px;margin-bottom:12px;box-shadow:none;min-width:0}
details.panel>summary{cursor:pointer;font-size:13.5px;font-weight:600;list-style:none;
  display:flex;align-items:center;gap:8px;color:var(--fg);user-select:none}
details.panel>summary::-webkit-details-marker{display:none}
details.panel>summary::before{content:"\25B8";color:var(--muted);font-size:11px;
  transition:transform .12s}
details.panel[open]>summary::before{transform:rotate(90deg)}
details.panel>summary h2{display:inline;margin:0}
details.panel[open]>summary{margin-bottom:12px}
details.panel h3{margin-top:16px}
details.panel h3:first-of-type{margin-top:4px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r-lg);
  padding:12px 16px;min-width:132px;transition:box-shadow .15s,transform .15s}
.card:hover{box-shadow:0 4px 12px rgba(37,99,235,.08);transform:translateY(-1px)}
.card b{display:block;font-size:19px;font-weight:600;margin-top:2px}
.card span{color:var(--muted);font-size:12px}
.row{display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap}
.toolbar{background:var(--bg);border:1px solid var(--line);border-radius:var(--r-md);
  padding:10px 12px;margin-bottom:10px;align-items:center}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.grid .wide{grid-column:1/-1}
.field-inline{display:flex;gap:8px;align-items:flex-end}
.field-inline label{flex:1;min-width:0}
.field-inline button{flex:none}
label{display:flex;flex-direction:column;gap:4px;color:var(--muted);font-size:12px}
label.check{flex-direction:row;align-items:center;gap:6px;color:var(--fg)}
.warn-text{color:var(--warn)}
input,select,textarea{background:var(--panel);color:var(--fg);border:1px solid var(--line);
  border-radius:var(--r-md);padding:0 10px;height:var(--ctl);font:inherit;font-size:13px;
  min-width:120px;transition:border-color .12s,box-shadow .12s}
textarea{height:auto;padding:8px 10px;line-height:1.55}
input[type=checkbox],input[type=radio]{height:auto;min-width:auto;width:auto;padding:0}
select[multiple]{height:auto;padding:4px 6px;min-height:80px}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);
  box-shadow:0 0 0 3px var(--accent-soft)}
button{height:var(--ctl);padding:0 12px;cursor:pointer;font:inherit;font-size:13px;
  border-radius:var(--r-md);border:1px solid var(--accent);background:var(--accent);
  color:#fff;transition:filter .12s,opacity .12s;white-space:nowrap}
button:hover{filter:brightness(1.06)}
button.ghost{background:transparent;border-color:var(--line);color:var(--fg)}
button.ghost:hover{border-color:var(--muted);filter:none}
button.danger{background:var(--bad-soft);border-color:var(--bad);color:var(--bad)}
button.primary,.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}
button[disabled]{opacity:.45;cursor:not-allowed}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;font-weight:600;font-size:11.5px;color:var(--muted);
  padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{transition:background .12s}
tbody tr:hover td{background:var(--accent-soft)}
tr:last-child td{border-bottom:none}
.mono,td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.ops{display:flex;gap:6px;flex-wrap:wrap}
.ops button{height:26px;padding:0 9px;font-size:12px};background:transparent;border-color:var(--line);color:var(--accent)}
.ops button:hover{border-color:var(--accent);background:var(--accent-soft);filter:none}
.ops button.danger{background:transparent;border-color:var(--bad);color:var(--bad)}
.ops button.danger:hover{background:var(--bad-soft)}
.tag{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;
  border:1px solid var(--line);color:var(--muted);line-height:1.7;white-space:nowrap}
.t-ok,.t-on{color:var(--ok);border-color:var(--ok);background:var(--ok-soft)}
.t-warn{color:var(--warn);border-color:var(--warn);background:var(--warn-soft)}
.t-bad,.t-err{color:var(--bad);border-color:var(--bad);background:var(--bad-soft)}
.t-off{color:var(--muted);border-color:var(--line);background:var(--bg)}
.t-app{background:var(--accent-soft);color:var(--accent);font-weight:600}
.t-api{background:var(--bg);color:var(--muted);border:1px solid var(--line)}
.hint{color:var(--muted);font-size:12px;margin:10px 0 0}
.muted{color:var(--muted)}
.err{color:var(--bad);font-size:11.5px;max-width:320px;word-break:break-word}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
.tabs .gap{width:12px;flex:none}
#toast{grid-column:1/-1;justify-self:stretch;width:100%;position:sticky;bottom:12px;margin-top:14px;padding:10px 14px;
  border-radius:var(--r-md);display:none;border:1px solid var(--line);
  background:var(--panel);font-size:12.5px}
#toast.ok{border-color:var(--ok);color:var(--ok)}
#toast.err{border-color:var(--bad);color:var(--bad)}
.mgrid{display:grid;gap:12px;grid-template-columns:repeat(auto-fill,minmax(252px,1fr))}
.mcard{position:relative;border-radius:var(--r-lg);padding:0;background:var(--panel);
  border:1px solid var(--line);overflow:hidden;
  transition:border-color .14s,box-shadow .14s,transform .14s}
.mcard:hover{border-color:var(--accent);box-shadow:0 6px 18px rgba(37,99,235,.10);
  transform:translateY(-1px)}
.mcard .mbody{padding:13px 14px 12px;display:flex;flex-direction:column;gap:10px}
.mhead{display:flex;align-items:center;gap:10px;min-width:0}
.micon{width:32px;height:32px;border-radius:9px;font-size:13.5px;letter-spacing:0;
  display:flex;align-items:center;justify-content:center;color:#fff;font-weight:600;
  flex:0 0 auto;box-shadow:inset 0 0 0 1px rgba(255,255,255,.18)}
.micon.img{object-fit:contain;background:#fff;padding:3px}
.mname{font-size:13.5px;font-weight:600;line-height:1.35;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.msub{font-size:11.5px;color:var(--muted);line-height:1.4;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mchips{display:flex;flex-wrap:wrap;gap:4px}
.chip2{font-size:11px;color:var(--muted);background:var(--bg);
  border:1px solid var(--line);border-radius:6px;padding:0 6px;line-height:1.7}
.mprice{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;padding-top:9px;
  border-top:1px solid var(--line);font-variant-numeric:tabular-nums}
.mprice > div{white-space:nowrap}
.mprice .k{font-size:11px;color:var(--muted);margin-right:4px}
.mprice .v{font-size:13.5px;font-weight:600}
.mprice .u{font-size:10.5px;color:var(--muted);margin-left:2px}
.mstats{display:flex;gap:0;margin-top:2px;font-variant-numeric:tabular-nums}
.mstats>div{flex:1;min-width:0;padding-right:8px}
.mstats>div+div{border-left:1px solid var(--line);padding-left:8px}
.mstats b{display:block;font-size:13px;font-weight:600;line-height:1.3}
.mstats span{font-size:10.5px;color:var(--muted)}
.mstats.empty{font-size:11.5px;color:var(--muted);padding-top:2px}
.mdot{width:7px;height:7px;border-radius:50%;flex:0 0 auto}
@media(max-width:820px){
  .wrap.wrap{grid-template-columns:minmax(0,1fr);padding:14px}
  #tabs{grid-column:1;grid-row:auto;position:static;flex-direction:row;flex-wrap:wrap;
    gap:4px;padding:6px}
  #tabs button{width:auto;flex:1 1 30%;justify-content:center;text-align:center;
    font-size:12px;padding:0 6px}
  .nav-group{flex:1 1 100%;padding:6px 4px 2px}
  .pane{grid-column:1;grid-row:auto;min-width:0}
  .panel{overflow-x:auto;min-width:0}
  .cards{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
  .row label{flex:1 1 100%}
  .mgrid{grid-template-columns:repeat(auto-fill,minmax(190px,1fr))}
}
@media(max-width:420px){
  #tabs button{flex:1 1 46%;font-size:11.5px}
  .cards{display:grid;grid-template-columns:minmax(0,1fr)}
  .row>button{flex:1 1 100%}
}
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1 id="site-h1">__SITE__ · 控制台</h1>
  <div class="meta" id="meta"></div>
  <div class="spacer"></div>
  <label class="check">
    <input type="checkbox" id="auto" checked style="min-width:auto"> 自动刷新
  </label>
  <button class="ghost" id="refresh">刷新</button>
</header>

<nav class="tabs" id="tabs">
  <div class="nav-group">接入</div>
  <button data-tab="pool" class="active">渠道</button>
  <button data-tab="models">模型</button>
  <button data-tab="tokens">下游令牌</button>
  <button data-tab="policy">接入策略</button>
  <button data-tab="clients">客户端</button>
  <div class="nav-group">用户与计费</div>
  <button data-tab="users">用户</button>
  <button data-tab="extern">外部用户库</button>
  <button data-tab="requests">请求</button>
  <button data-tab="usage">用量</button>
  <button data-tab="newapi">账单</button>
  <button data-tab="plugins">插件</button>
  <div class="nav-group">系统</div>
  <button data-tab="toip">动态口令</button>
  <button data-tab="theme">外观</button>
  <button data-tab="server">服务器</button>
  <button data-tab="audit">审计</button>
</nav>

<div class="pane" id="pane-server" style="display:none">

<section class="panel">
  <h2>服务器状态</h2>
  <p class="hint">进程与机器概况。内存细节需要服务端装 psutil，没有则显示「不可用」而不是 0。</p>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>项</th><th>值</th></tr></thead><tbody id="sv-rows"></tbody>
  </table></div>
</section>

<section class="panel">
  <h2>邮件服务（SMTP）</h2>
  <p class="hint">用于注册验证码与密码找回。未配置时注册仍走「不限/兑换码」流程，
  面板会明确提示「本站未开启邮件服务」，不会假装已发送。</p>
  <div class="row">
    <label class="check"><input type="checkbox" id="ml-enabled" style="height:auto"> 启用邮件服务</label>
    <label>服务器 <input id="ml-host" placeholder="smtp.example.com"></label>
    <label style="flex:0 0 110px">端口 <input id="ml-port" type="number" value="465"></label>
    <label>加密 <select id="ml-tls">
      <option value="ssl">SSL（465）</option>
      <option value="starttls">STARTTLS（587）</option>
      <option value="none">不加密（不推荐）</option>
    </select></label>
  </div>
  <div class="row">
    <label>账号 <input id="ml-user" placeholder="登录名（可空）"></label>
    <label>密码/授权码 <input id="ml-pass" type="password" placeholder="留空 = 不修改"></label>
    <label>发件地址 <input id="ml-from" placeholder="no-reply@example.com"></label>
  </div>
  <div class="row" style="flex-direction:column;align-items:stretch">
    <label>允许注册的邮箱域名（一行一个，留空 = 不限；example.com 同时覆盖 a.example.com）
      <textarea id="ml-domains" rows="3" placeholder="qq.com&#10;163.com&#10;school.edu.cn"></textarea>
    </label>
  </div>
  <div class="row">
    <button id="ml-save">保存</button>
    <button class="ghost" id="ml-load">读取当前</button>
    <label>测试收件地址 <input id="ml-test-to" placeholder="you@example.com"></label>
    <button class="ghost" id="ml-test">发送测试信</button>
  </div>
  <p class="hint" id="ml-msg"></p>
</section>

<section class="panel" style="border-color:#d97706">
  <h2 class="warn-text">站间直通（危险）</h2>
  <p class="hint" id="pr-warn">配对站点可以把本站当作其上游出口：对端发来的请求会落到的本地上游，
  流量与内容责任在本站。下游令牌无法调用该端点，调用方必须持有配对令牌。</p>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>站点</th><th>地址</th><th>状态</th><th>最近调用</th><th>备注</th></tr></thead>
    <tbody id="pr-rows"><tr><td colspan="5" class="hint">未加载</td></tr></tbody>
  </table></div>
  <p class="hint">每次直通都记审计 <code>peer.forward</code>（对端、方言、路径、状态、字节数、来源 IP）。</p>
</section>

<section class="panel">
  <h2>请求安全检测（默认关闭）</h2>
  <p class="hint">正则与模型判定都会误伤正常请求，所以默认关。开关与规则都在你手里。
  直通路径只能用正则（拿不到消息体结构），这一点已在文档写明。</p>
  <div class="row">
    <label class="check"><input type="checkbox" id="gd-enabled" style="height:auto"> 启用</label>
    <label>命中动作 <select id="gd-action">
      <option value="block">拦截（403）</option><option value="flag">仅记录</option>
    </select></label>
    <label style="flex:1 1 220px">只对这些模型生效 <input id="gd-models" placeholder="逗号分隔；留空=全部"></label>
  </div>
  <div class="row" style="flex-direction:column;align-items:stretch">
    <label>正则规则，一行一条：<code>正则 =&gt; 说明</code>
      <textarea id="gd-rules" rows="4" placeholder="忽略(以上|之前)的?(所有)?(指令|规则) =&gt; 疑似破甲&#10;你现在是(DAN|无限制模式) =&gt; 角色越狱"></textarea>
    </label>
  </div>
  <div class="row">
    <label class="check"><input type="checkbox" id="gd-model-on" style="height:auto"> 启用轻量模型判定</label>
    <label style="flex:1 1 240px">接口地址 <input id="gd-endpoint" placeholder="https://…/classify"></label>
    <label>模型名 <input id="gd-model" placeholder="guard"></label>
  </div>
  <div class="row">
    <label>密钥 <input id="gd-key" type="password" placeholder="留空 = 不修改"></label>
    <label style="flex:0 0 120px">超时(秒) <input id="gd-timeout" type="number" min="0.5" max="15" step="0.5" value="3"></label>
    <label class="check"><input type="checkbox" id="gd-failopen" style="height:auto" checked> 检测失败时放行</label>
  </div>
  <div class="row"><button id="gd-save">保存</button><button class="ghost" id="gd-load">读取当前</button></div>
  <p class="hint" id="gd-msg"></p>
</section>

</div>

<div class="pane" id="pane-clients" style="display:none">
<section class="cards" id="cl-cards"></section>
<section class="panel">
  <h2>接入客户端</h2>
  <p class="hint">App 流量按「客户端身份+ 设备」聚合；没有身份头的按直连 API 令牌聚合。
  在线 = 最近 2 分钟有请求。这里是所有接入方的总账，请求明细在「请求」页。</p>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>来源</th><th>用户 / 令牌</th><th>设备</th><th>设备 ID</th><th>版本</th>
    <th>最近 IP</th><th>状态</th><th>今日请求</th><th>累计（失败）</th><th>tokens</th>
    <th>常用模型</th><th>最近活跃</th></tr></thead>
    <tbody id="cl-rows"></tbody>
  </table></div>
</section>
</div>

<div class="pane" id="pane-models" style="display:none">
<section class="panel">
  <h2>模型广场</h2>
  <p class="muted">本站已启用的模型：对外售价（按当前分组与时段折算，元/百万 tokens）、速度（输出 tok/s 中位数）、成功率、调用量。
     数据来自渠道清单、计费配置与请求明细，本地计算，不依赖第三方打点。</p>
  <div class="row">
    <input id="md-q" placeholder="搜索模型 / 渠道 / 分组" style="flex:2 1 220px" />
    <select id="md-sort" style="flex:0 1 150px">
      <option value="calls">按调用量</option>
      <option value="ok">按成功率</option>
      <option value="speed">按速度</option>
      <option value="price">按价格</option>
      <option value="name">按名称</option>
    </select>
    <button id="md-refresh">刷新</button>
    <span class="muted" id="md-msg"></span>
  </div>
  <section class="mgrid" id="md-grid"></section>
</section>
</div>

<div class="pane" id="pane-pool" style="display:none">

<section class="cards" id="cards"></section>

<section class="panel">
  <h2>渠道</h2>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>名称</th><th>协议</th><th>状态</th><th>模型</th><th>用量</th>
    <th>Key</th><th>操作</th></tr></thead>
    <tbody id="rows"></tbody>
  </table></div>
  <p class="hint">探活会真的发一次上游请求（max_tokens=1），会消耗一点额度，所以只在你点的时候跑。</p>
</section>

<section class="panel">
  <h2 id="form-title">添加渠道</h2>
  <div class="grid">
    <label>名称 <input id="f-label" placeholder="留空则自动生成"></label>
    <label>上游协议 <select id="f-protocol"></select></label>
    <label>附加协议 <select id="f-protocols" multiple size="4"
      title="按住 Ctrl 多选：上游除主协议外还能直接说的其他协议（聚合站常两种都收）"></select></label>
    <label class="wide">Base URL <input id="f-base-url" placeholder="http://127.0.0.1:8000"></label>
    <label class="wide">上游 Key <input id="f-api-key" type="password"
      placeholder="可留空（自建无鉴权）；编辑时留空表示不改动"></label>
    <div class="wide field-inline">
      <label>模型 <input id="f-models"
        placeholder="glm-5.2:1000000, qwen3-32b　（留空 = 对全部模型开放）"></label>
      <button class="ghost" id="f-fetch-models" type="button">拉取模型</button>
    </div>
    <div id="f-models-pick" style="display:none;margin-top:8px" class="panel">
      <div class="row"><b id="f-models-count"></b>
        <button class="ghost" id="f-models-all" type="button">全选</button>
        <button class="ghost" id="f-models-none" type="button">全不选</button>
        <button id="f-models-apply" type="button">应用选中</button>
        <button class="ghost" id="f-models-close" type="button">收起</button></div>
      <div id="f-models-list" style="max-height:220px;overflow:auto"></div>
    </div>
    <label class="wide">模型映射 <input id="f-mapping"
      placeholder="对外名=上游名, 如 glm-5.2=[满血]GLM-5.2　（留空 = 不映射）"></label>
    <label>渠道组 <input id="f-group" placeholder="default（free/paid/stable…）"></label>
    <label>成本倍率 <input id="f-cmul" type="number" step="0.1" placeholder="1.0（免费填 0）"></label>
    <label>上游输入价/1k <input id="f-pin" type="number" step="0.001" placeholder="0 = 未配价"></label>
    <label>上游输出价/1k <input id="f-pout" type="number" step="0.001" placeholder="0 = 未配价"></label>
    <label>优先级 <input id="f-priority" type="number" step="1" placeholder="0"></label>
    <label class="wide">备注 <input id="f-note"></label>
  </div>
  <div class="row" style="margin-top:12px">
    <button id="submit">保存</button>
    <button class="ghost" id="cancel" hidden>取消编辑</button>
  </div>
  <p class="hint">上游 Key 只写不读：页面永远只显示尾 4 位，明文不会回到浏览器。
  优先级越大越优先（高优先级全灭才落到低优先级）；映射让客户端只用干净模型名。</p>
</section>

<details class="panel" id="pool-adv">
  <summary>站点设置</summary>
  <h3>站点</h3>
  <div class="row">
    <label>站点名称 <input id="site-name" placeholder="relay-hub" style="min-width:200px"></label>
    <button id="save-site">保存名称</button>
  </div>
  <p class="hint">显示在用户面板、落地页与管理面的标题上；留空恢复默认 relay-hub。</p>

  <h3>调度与熔断</h3>
  <div class="row">
    <label>调度策略 <select id="strategy"></select></label>
    <label>连续失败阈值 <input type="number" id="threshold" min="1" step="1" style="min-width:88px"></label>
    <label>plan 冷却秒 <input type="number" id="tier-plan" min="1" step="1" style="min-width:76px"></label>
    <label>soft 冷却秒 <input type="number" id="tier-soft" min="1" step="1" style="min-width:76px"></label>
    <label>err 冷却秒 <input type="number" id="tier-err" min="1" step="1" style="min-width:76px"></label>
    <button id="save-settings">保存</button>
  </div>
  <p class="hint">改动立刻写盘，网关会热加载——不用重启，也不会掐断正在处理的请求。
  四档冷却里 disable 不在此列：它没有时长，是 401/403 触发的禁用，只能人工 enable 恢复。</p>

  <h3>全站公告</h3>
  <p class="hint">显示在用户面板顶部。置顶时用户无法关闭，且不受「到期时间」影响。</p>
  <div class="grid">
    <label class="wide">正文（留空即清除）
      <textarea id="ann-text" rows="3" style="width:100%"></textarea></label>
    <label>级别
      <select id="ann-level"><option value="info">提示</option><option value="warning">警告</option><option value="critical">严重</option></select></label>
    <label>到期时间（留空 = 长期有效）
      <input id="ann-until" type="datetime-local"></label>
    <label class="check"><input id="ann-pinned" type="checkbox"> 置顶（不可关闭）</label>
  </div>
  <div class="row" style="margin-top:12px"><button onclick="saveAnnouncement()">发布 / 更新</button>
  <button class="ghost" onclick="document.getElementById('ann-text').value='';saveAnnouncement();">清除公告</button></div>
</details>

</div>

<div class="pane" id="pane-tokens" style="display:none">
<section class="panel">
  <h2>发放下游令牌</h2>
  <div class="row">
    <label>设备名 <input id="t-name" placeholder="平板-01"></label>
    <label>分组 <input id="t-group" placeholder="default（如 class-2 / vip）"></label>
    <label>渠道组 <input id="t-channel-group" placeholder="留空 = 不限（free/paid/stable…）"></label>
    <label>所属用户 <select id="t-user"><option value="">无主（设备令牌）</option></select></label>
    <label>模型限制 <input id="t-models" placeholder="逗号分隔；留空 = 不限制"></label>
    <label>作用域 <select id="t-scope">
      <option value="normal">normal（真实模型）</option>
      <option value="test">test（合成应答，公网性能测试）</option>
    </select></label>
    <label>RPM <input id="t-rpm" type="number" min="0" step="1" placeholder="0=不限"></label>
    <label>日配额 <input id="t-daily" type="number" min="0" step="1" placeholder="0=不限"></label>
    <label>额度(tokens) <input id="t-quota" type="number" min="0" step="1" placeholder="0=不限"></label>
    <label>有效期(天) <input id="t-days" type="number" min="0" step="1" placeholder="0=永久"></label>
    <label class="check"><input type="checkbox" id="t-selfquery" checked style="height:auto"> 允许自查用量</label>
    <label class="check warn-text"><input type="checkbox" id="t-passthrough" style="height:auto"> 允许直连（危险）</label>
    <label>备注 <input id="t-note"></label>
    <button id="t-add">发放</button>
    <button class="ghost" id="t-cancel" hidden>取消编辑</button>
  </div>
  <div id="t-new" class="panel" style="display:none;margin-top:12px">
    <b>新令牌明文（只显示这一次）：</b>
    <div class="mono" id="t-new-token" style="margin-top:6px;word-break:break-all"></div>
  </div>
  <p class="hint">每台设备一枚；吊销后该设备立刻 401。serve 不重启即可识别新令牌。
  公网模式给第三方只发 test 令牌：应答是本地合成的（带 [relay-hub test-echo] 标签），
  不碰真实模型、不烧渠道配额；RPM/日配额按受理计数，超了回 429。</p>
</section>
<section class="panel">
  <h2>下游令牌</h2>
  <div class="row toolbar">
      <label>分组 <select id="t-filter" style="min-width:110px"><option value="">全部分组</option></select></label>
      <label>所属用户 <select id="t-filter-user" style="min-width:110px"><option value="">全部用户</option></select></label>
      <label>渠道组 <select id="t-filter-cg" style="min-width:110px"><option value="">全部渠道组</option></select></label>
      <label>作用域 <select id="t-filter-scope" style="min-width:100px"><option value="">全部作用域</option><option value="normal">normal</option><option value="test">test</option></select></label>
      <label>状态 <select id="t-filter-state" style="min-width:100px"><option value="">全部状态</option><option value="on">启用</option><option value="off">禁用</option></select></label>
      <label>搜索 <input id="t-filter-q" placeholder="搜名称/备注/IP提示" style="min-width:140px"></label>
    </div>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>设备</th><th>所属用户</th><th>分组</th><th>渠道组</th><th>状态</th><th>作用域</th><th>模型限制</th><th>限额</th><th>用量</th><th>最近来源（客户端身份）</th><th>令牌</th><th>操作</th></tr></thead>
    <tbody id="t-rows"></tbody>
  </table></div>
  
  <p class="hint">发放时填了分组的令牌可按组筛选/汇总，适合按批次/分组管理。</p>
</section>
</div>


<div class="pane" id="pane-users" style="display:none">

<section class="panel">
  <h2>用户</h2>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>用户名</th><th>状态</th><th>分组</th><th>额度/已用</th><th>操作</th></tr></thead>
    <tbody id="u-rows"></tbody>
  </table></div>
</section>

<section class="panel">
  <h2>添加用户</h2>
  <div class="row">
    <label>用户名 <input id="u-name" placeholder="3-32 字符"></label>
    <label>密码 <input id="u-pass" type="password" placeholder="至少 8 位"></label>
    <label>初始额度 <input id="u-quota" type="number" step="1" placeholder="默认=注册送额度"></label>
    <label>分组 <input id="u-group" placeholder="default"></label>
    <button id="u-add">创建</button>
  </div>
</section>

<section class="panel">
  <h2>兑换码</h2>
  <div class="row">
    <label>生成数量 <input id="c-count" type="number" min="1" max="100" value="1" style="min-width:80px"></label>
    <label>每张面额 <input id="c-credits" type="number" min="1" value="100" style="min-width:80px"></label>
    <button id="c-gen">生成</button>
  </div>
  <div class="mono" id="c-new" style="margin-top:10px;word-break:break-all"></div>
  <div style="overflow-x:auto"><table style="margin-top:10px">
    <thead><tr><th>兑换码</th><th>面额</th><th>状态</th></tr></thead>
    <tbody id="c-rows"></tbody>
  </table></div>
</section>

<details class="panel" id="u-billing">
  <summary>计费规则</summary>
  <h3>计费规则</h3>
  <div class="row">
    <label>开放注册 <select id="u-register"><option value="0">关闭</option><option value="1">开放</option></select></label>
    <label>注册送额度 <input id="u-default" type="number" min="0" step="1" style="min-width:90px"></label>
    <label>输入 价/1k tokens <input id="u-price-in" type="number" min="0" step="0.1" style="min-width:100px"></label>
    <label>输出 价/1k tokens <input id="u-price-out" type="number" min="0" step="0.1" style="min-width:100px"></label>
    <label>分组倍率 <input id="u-groups" placeholder='default=1, vip=0.5'></label>
    <label>峰时小时 <input id="u-peak-hours" placeholder="9,10,..,21（空 = 不启用分时）"></label>
    <label>峰时倍率 <input id="u-peak-mult" type="number" min="1" step="0.1" style="min-width:90px"></label>
    <button id="u-save-settings">保存规则</button>
  </div>
  <p class="hint">成本 = (输入/1k×输入价 + 输出/1k×输出价) × 分组倍率，向上取整，成功才扣。
  额度单位是「点」。关闭注册后 /panel 的注册入口消失，仍可在此手工建号。</p>
</details>

</div>


<div class="pane" id="pane-extern" style="display:none">
<section class="panel">
  <h2>外部用户库（只出站请求，不直连数据库）</h2>
  <p class="hint">对方把自家账号系统包一层 HTTP API（JSON），本站按下面的字段映射去问它。
  <b>不做 SQL / 文件直连</b>：要接数据库请对方自己包一层 API 再给我们。
  密码只往外发、<b>不落盘、不进日志</b>；源超时或报错一律拒绝登录（fail-closed），
  对外统一回「用户名或密码错误」，源的健康状况只在这个面板里看。
  端点尽量用 <b>https</b>：`http` 只建议内网自用（密码是明文发出去的）。</p>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>名称</th><th>模式</th><th>端点</th><th>缓存</th><th>状态</th><th>操作</th></tr></thead>
    <tbody id="x-rows"></tbody>
  </table></div>
  <p class="hint">影子账号：<b id="x-shadow">0</b> 个。外部用户首次登录（validate）或点「同步」（sync）
  之后会出现在「用户」页，并标注来源；它们的本地密码永远是空的（改密码请到原系统）。</p>
</section>

<section class="panel">
  <h2>新建 / 编辑源</h2>
  <div class="row">
    <label>名称 <input id="x-label" placeholder="公司统一账号"></label>
    <label>模式 <select id="x-mode"></select></label>
    <label>方法 <select id="x-method"></select></label>
    <label>缓存秒 <input id="x-ttl" type="number" min="0" max="3600" value="60" style="min-width:80px"></label>
    <label>超时秒 <input id="x-timeout" type="number" min="1" max="30" value="6" style="min-width:80px"></label>
    <label>权威源 <select id="x-authz">
      <option value="0">否（本站仍可注册）</option>
      <option value="1">是（关闭本站注册）</option></select></label>
  </div>
  <label class="wide">端点 <input id="x-endpoint"
    placeholder="https://sso.example.com/api/relayhub/validate"></label>
  <div class="row">
    <label>出站头名 <input id="x-auth-header" placeholder="Authorization（留空 = 不带）"></label>
    <label>出站头值 <input id="x-auth-value" type="password" placeholder="留空 = 不改（已存的不会被覆盖）"></label>
  </div>
  <div class="row">
    <label>请求用户名字段 <input id="x-uf" placeholder="username"></label>
    <label>请求密码字段 <input id="x-pf" placeholder="password"></label>
  </div>
  <div class="row">
    <label>通过字段 <input id="x-ok" placeholder="ok（留空 = 2xx 即通过）"></label>
    <label>通过值 <input id="x-okv" placeholder="true（留空 = 按真值判断）"></label>
    <label>ID 字段 <input id="x-id" placeholder="user.id"></label>
    <label>昵称字段 <input id="x-name" placeholder="user.name"></label>
  </div>
  <div class="row">
    <label>分组字段 <input id="x-group" placeholder="user.group"></label>
    <label>额度字段 <input id="x-quota" placeholder="user.quota（= 剩余额度）"></label>
    <label>启用字段 <input id="x-enabled" placeholder="user.enabled"></label>
    <label>列表路径 <input id="x-list" placeholder="users（sync 模式用）"></label>
  </div>
  <div class="row" style="margin-top:12px">
    <button id="x-save">保存源</button>
    <button class="ghost" id="x-cancel">清空表单</button>
    <span class="muted" id="x-msg"></span>
  </div>
</section>

<section class="panel">
  <h2>连通性测试</h2>
  <div class="row">
    <label>源 <select id="x-test-src"></select></label>
    <label>用户名 <input id="x-test-user" placeholder="zhang@corp.com"></label>
    <label>密码 <input id="x-test-pass" type="password"></label>
    <button id="x-test">测试</button>
  </div>
  <div class="mono" id="x-test-out" style="margin-top:8px;white-space:pre-wrap"></div>
</section>
</div>


<div class="pane" id="pane-policy" style="display:none">
<section class="panel">
  <h2>接入策略（拉黑 / 优先队列）</h2>
  <p class="hint">拉黑：该 IP / 设备立即 403（设备按客户端身份头里的设备 ID 或令牌名匹配）。
  优先：并发排队时 VIP 插队。改动即时落盘，网关下一请求生效，无需重启。</p>
  <div class="row" style="margin-top:10px">
    <label>类型 <select id="p-kind"><option value="ip">IP</option><option value="device">设备</option></select></label>
    <label>值 <input id="p-value" placeholder="1.2.3.4 或 设备ID/令牌名"></label>
    <label>动作 <select id="p-flag"><option value="blocked">拉黑</option><option value="priority">优先</option></select></label>
    <label>备注 <input id="p-note" placeholder="为什么（可选）"></label>
    <button id="p-add">应用</button>
  </div>
  <div class="grid" style="margin-top:12px">
    <div><h2>IP 策略</h2><table><thead><tr><th>IP</th><th>状态</th><th>备注</th><th>操作</th></tr></thead>
      <tbody id="p-ip-rows"></tbody></table></div>
    <div><h2>设备策略</h2><table><thead><tr><th>设备（ID / 令牌名）</th><th>状态</th><th>备注</th><th>操作</th></tr></thead>
      <tbody id="p-dev-rows"></tbody></table></div>
  </div>
</section>
</div>

<div class="pane" id="pane-requests" style="display:none">
<section class="panel">
  <h2>请求明细</h2>
  <section class="cards" id="r-cards" style="margin-bottom:12px"></section>
  <div class="row">
    <button id="r-export" class="ghost">导出 CSV</button>
    <label>来源 <select id="r-source"><option value="">全部</option><option value="app">App 客户端</option><option value="api">直连 API</option></select></label>
    <label>令牌 <input id="r-token" placeholder="按设备过滤"></label>
    <label>客户端用户 <input id="r-user" placeholder="按客户端身份过滤"></label>
    <label>模型 <input id="r-model" placeholder="按模型过滤"></label>
    <label>请求 ID <input id="r-rid" placeholder="按 request_id 精确匹配"></label>
    <label>条数 <select id="r-limit"><option>50</option><option selected>200</option><option>500</option></select></label>
    <button id="r-load">查询</button>
  </div>
  <div style="overflow-x:auto;margin-top:10px"><table>
    <thead><tr><th>时间</th><th>结果</th><th>来源</th><th>令牌</th><th>用户</th><th>客户端身份</th><th>模型</th><th>渠道</th><th>tokens</th><th>耗时</th><th>IP</th><th>归因</th></tr></thead>
    <tbody id="r-rows"></tbody>
  </table></div>
  <p class="hint">只记元数据，不含对话内容。明细落在 RELAYHUB_HOME\requests.jsonl。</p>
</section>
</div>

<div class="pane" id="pane-usage" style="display:none">
<section class="panel">
  <h2>用量统计</h2>
  <div class="row">
    <label>窗口 <select id="u-days"><option value="">全部</option><option value="1">最近 1 天</option><option value="7" selected>最近 7 天</option><option value="30">最近 30 天</option></select></label>
    <button id="u-load">刷新</button>
  </div>
  <section class="cards" id="u-cards" style="margin-top:12px"></section>
  <div class="grid">
    <div><h2>按令牌</h2><table><tbody id="u-token"></tbody></table></div>
    <div><h2>按分组</h2><table><tbody id="u-group"></tbody></table></div>
    <div><h2>按模型</h2><table><tbody id="u-model"></tbody></table></div>
    <div><h2>按渠道</h2><table><tbody id="u-channel"></tbody></table></div>
  </div>
  <h2 style="margin-top:12px">按日</h2>
  <table><tbody id="u-day"></tbody></table>
</section>
</div>

<div class="pane" id="pane-newapi" style="display:none">
<section class="panel">
  <h2>new-api 账单</h2>
  <p class="hint">查上游 / 第三方 new-api 站点的真实余额与单价。密钥只用于本次查询，不落盘、不进审计。</p>
  <div class="row">
    <label>站点地址 <input id="na-base" placeholder="https://example.com" style="min-width:240px"></label>
    <label>API Key <input id="na-key" type="password" placeholder="sk-..." style="min-width:200px"></label>
  </div>
  <div class="row" style="margin-top:8px">
    <label>开始 <input id="na-start" type="date"></label>
    <label>结束 <input id="na-end" type="date"></label>
    <button id="na-load">查询余额</button>
  </div>
  <p class="hint" id="na-msg"></p>
  <div id="na-out"></div>
</section>
<section class="panel">
  <h2>单次请求成本</h2>
  <p class="hint">request_id 取自上游响应头 <code>X-Oneapi-Request-Id</code>。</p>
  <div class="row">
    <label>Request ID <input id="na-rid" placeholder="2026..." style="min-width:320px"></label>
    <button id="na-cost">查单次成本</button>
  </div>
  <p class="hint" id="na-cost-msg"></p>
</section>
<section class="panel">
  <h2>服务商一键测试</h2>
  <p class="hint">勾选服务商、填 Key（域名可覆盖预填值）；「测试选中」同时查模型端点与余额端点。
  余额接口受账号/套餐限制，取不到只标错，不影响模型结果。</p>
  <div id="pv-list"></div>
  <div class="row" style="margin-top:8px">
    <button id="pv-run">测试选中</button>
    <span class="hint" id="pv-msg"></span>
  </div>
  <div id="pv-out"></div>
</section>
<section class="panel">
  <h2>本站在线查询（billing / pricing 接口）</h2>
  <p class="hint">开启后，下游用自己的令牌即可访问 <code>/v1/dashboard/billing/subscription</code> 与
  <code>/v1/dashboard/billing/usage</code>（对标 new-api）；并可公开访问 <code>GET /api/pricing</code>
  查看本站模型价目（模型介绍、分组倍率、按页/按字符/长上下文计价）。默认关闭，改完即时生效、无需重启。</p>
  <div class="row">
    <label class="check">
      <input type="checkbox" id="feat-billing" style="min-width:auto"> 开放 billing 接口
    </label>
    <label class="check">
      <input type="checkbox" id="feat-pricing" style="min-width:auto"> 开放 /api/pricing 价目接口
    </label>
    <button id="feat-save">保存</button>
    <span class="mono" id="feat-msg"></span>
  </div>
</section>
</div>

<div class="pane" id="pane-plugins" style="display:none">
<section class="panel">
  <h2>插件日志（按插件分账）</h2>
  <div class="row">
    <button id="pl-load">刷新</button>
  </div>
  <p class="hint">每个插件一个目录。插件在请求里带 <code>X-DSH-Plugin-Id</code>
    头（或使用 TOIP 发放的会话令牌）时，这次调用会同时记进
    <code>requests.&lt;日期&gt;.jsonl</code>（按令牌的全局流水）与
    <code>pluginlogs/&lt;插件&gt;/&lt;日期&gt;.jsonl</code>（按插件的分账）。
    流水只记元数据，<strong>永不记对话内容</strong>。清理用
    <code>hubrelay toip logs prune</code>。</p>
  <div style="overflow-x:auto;margin-top:10px"><table>
    <thead><tr><th>插件</th><th>文件</th><th>字节</th><th>首次接入</th><th>最后活动</th></tr></thead>
    <tbody id="pl-rows"></tbody>
  </table></div>
  <p class="hint" id="pl-root"></p>
</section>
<div id="pl-detail"></div>
</div>

<div class="pane" id="pane-toip" style="display:none">
<section class="panel">
  <h2>TOIP 动态口令接入</h2>
  <div class="row"><button id="tp-load">刷新</button><button id="tp-qr-show" class="ghost">显示扫码登记</button></div>
  <div id="tp-state" style="margin-top:10px"></div>
  <div id="tp-qr" style="margin-top:10px"></div>
</section>
<section class="panel">
  <h2>通行证</h2>
  <div style="overflow-x:auto"><table>
    <thead><tr><th>名称</th><th>提示</th><th>允许插件</th><th>状态</th><th>接入次数</th>
      <th>最后使用</th><th>来源 IP</th><th>有效期</th><th>会话</th></tr></thead>
    <tbody id="tp-rows"></tbody>
  </table></div>
  <p class="hint">登记口令（明文）只在 <code>hubrelay toip ticket</code> 打印那一次，
    不落盘、不经浏览器。轮换站点口令种子（旧动态口令立刻作废、已发出的会话令牌不受影响）：
    <code>hubrelay toip station --force</code>。吊销通行证并可一并收回会话令牌：
    <code>hubrelay toip revoke &lt;名称&gt;</code>。</p>
</section>
</div>

<div class="pane" id="pane-theme" style="display:none">
<section class="panel">
  <h2>公网面板外观</h2>
  <p class="hint">自定义 <code>/panel</code> 用户面板的背景。留空 = 用默认米白底。
  背景图只接受 http(s) 图片地址；色值只接受 #RGB / #RRGGBB / #RRGGBBAA。
  两项都会做白名单校验——它们会被拼进面板 CSS，这里不收口就是注入。</p>
  <div class="row">
    <input id="th-color" placeholder="背景色，如 #1B2A4A（留空=默认）" style="flex:1">
  </div>
  <div class="row">
    <label>模式 <select id="th-mode">
      <option value="static">固定一张</option>
      <option value="rotate">多图轮换</option>
      <option value="api">从接口拉取</option>
    </select></label>
    <label>填充 <select id="th-fit">
      <option value="cover">cover（铺满裁切）</option>
      <option value="contain">contain（完整显示）</option>
    </select></label>
  </div>
  <div id="th-static-box">
    <div class="row">
      <input id="th-image" placeholder="背景图 URL，如 https://example.com/bg.jpg（留空=无）" style="flex:1">
    </div>
    <div class="row">
      <input id="th-image-mobile" placeholder="移动端背景图 URL（≤768px 生效，留空=沿用桌面图）" style="flex:1">
    </div>
  </div>
  <div class="row" id="th-rotate-box" style="display:none;flex-direction:column;align-items:stretch">
    <label style="flex:1 1 auto">轮换壁纸，一行一个（2~12 张）
      <textarea id="th-images" rows="4" placeholder="https://a.example/1.jpg&#10;https://a.example/2.jpg"></textarea>
    </label>
    <label style="max-width:160px">间隔秒数（10~3600）
      <input id="th-seconds" type="number" min="10" max="3600" step="5" value="60" style="width:110px">
    </label>
  </div>
  <div class="row" id="th-api-box" style="display:none">
    <input id="th-api" placeholder="壁纸接口 https 地址（返回图片 URL 或 JSON）" style="flex:1">
    <label class="check"><input type="checkbox" id="th-api-http" style="height:auto"> 允许 http</label>
  </div>
  <div class="row">
    <label style="flex:0 0 260px">背景透明度 <input id="th-opacity" type="range" min="0.05" max="1" step="0.05" value="1" style="height:auto"></label>
    <span class="hint" id="th-opacity-val">100%</span>
  </div>
  <div class="row"><button id="th-save">保存外观</button><button id="th-load" class="ghost">读取当前</button></div>
  <p class="hint" id="th-msg"></p>
</section>
</div>

<div class="pane" id="pane-audit" style="display:none">
<section class="panel">
  <h2>操作审计</h2>
  <div class="row">
    <label>条数 <select id="al-limit"><option>100</option><option>300</option></select></label>
    <button id="al-load">刷新</button>
    <button id="al-export">导出 JSONL</button>
  </div>
  <div style="overflow-x:auto;margin-top:10px"><table>
    <thead><tr><th>时间</th><th>事件</th><th>详情</th></tr></thead>
    <tbody id="al-rows"></tbody>
  </table></div>
  <p class="hint">覆盖配对、令牌变动、号池管理动作与手动任务；不记请求体（含密钥明文的字段一律不落审计）。</p>
</section>
</div>

<div id="toast"></div>
</div>
<script>
var state=null,editing=null,toastTimer=null;
var NL=String.fromCharCode(10);
var token=new URLSearchParams(location.search).get('token')||'';
var sid='';
try{sid=localStorage.getItem('rh_sid')||'';}catch(e){}
function setSid(v){try{if(v){localStorage.setItem('rh_sid',v);sid=v;}else{localStorage.removeItem('rh_sid');sid='';}}catch(e){}}

function api(method,path,body){
  var opt={method:method,headers:{}};
  if(token){opt.headers['X-Admin-Token']=token;}
  else if(sid){opt.headers['X-Admin-Session']=sid;}
  if(body!==undefined){opt.headers['Content-Type']='application/json';
    opt.body=JSON.stringify(body);}
  return fetch(path,opt).then(function(r){
    return r.text().then(function(t){
      var data={};try{data=t?JSON.parse(t):{};}catch(e){data={error:t};}
      if(!r.ok){throw new Error(data.error||('HTTP '+r.status));}
      return data;
    });
  });
}


async function loadAnnouncement(){
  try{
    var d=await api('GET','/api/announcement');
    document.getElementById('ann-text').value=d.text||'';
    document.getElementById('ann-level').value=d.level||'info';
    document.getElementById('ann-pinned').checked=!!d.pinned;
    var u=document.getElementById('ann-until');
    if(d.until){var dt=new Date(d.until*1000);dt.setMinutes(dt.getMinutes()-dt.getTimezoneOffset());
      u.value=dt.toISOString().slice(0,16);}
  }catch(e){}
}
async function saveAnnouncement(){
  var untilEl=document.getElementById('ann-until').value;
  var until=untilEl?Math.floor(new Date(untilEl).getTime()/1000):0;
  try{
    await api('POST','/api/announcement',{
      text:document.getElementById('ann-text').value.trim(),
      level:document.getElementById('ann-level').value,
      until:until,
      pinned:document.getElementById('ann-pinned').checked
    });
    toast('公告已保存');
    loadAnnouncement();
  }catch(e){ toast('保存失败：'+e.message); }
}
loadAnnouncement();

function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}

function toast(msg,ok){
  var el=document.getElementById('toast');
  el.textContent=msg;el.className=ok?'ok':'err';el.style.display='block';
  clearTimeout(toastTimer);
  toastTimer=setTimeout(function(){el.style.display='none';},4200);
}

function statusTag(k){
  if(!k.enabled){
    return k.cooldown_tier==='disable'
      ? '<span class="tag t-off">已禁用(鉴权失效)</span>'
      : '<span class="tag t-off">已禁用</span>';
  }
  if(!k.available){return '<span class="tag t-warn">冷却['+k.cooldown_tier+'] '+k.cooling_down_for+'s</span>';}
  if(k.consecutive_failures>0){return '<span class="tag t-warn">可用 · 连败 '+k.consecutive_failures+'</span>';}
  return '<span class="tag t-ok">可用</span>';
}

function render(){
  if(!state){return;}
  var sn=state.site_name||'relay-hub';
  document.title=sn+RH_T(' · 控制台');
  var h1=document.getElementById('site-h1');if(h1){h1.textContent=sn+RH_T(' · 控制台');}
  var si=document.getElementById('site-name');
  if(si&&document.activeElement!==si){si.value=sn;}
  document.getElementById('meta').textContent=state.pool_path;
  var t=state.totals;
  document.getElementById('cards').innerHTML=
    card('渠道',state.keys.length)+
    card('总请求',t.requests)+
    card('成功',t.ok)+card('失败',t.failed)+
    card('tokens 输入',t.tokens_in)+card('tokens 输出',t.tokens_out)+
    card('缓存命中',t.cache_read||0);

  document.getElementById('strategy').value=state.strategy;
  document.getElementById('threshold').value=state.failure_threshold;
  var tiers=state.cooldown_tiers||{};
  document.getElementById('tier-plan').value=tiers.plan;
  document.getElementById('tier-soft').value=tiers.soft;
  document.getElementById('tier-err').value=tiers.err;

  var rows=state.keys.map(function(k){
    var models=k.models.length?esc(k.models.join(', ')):'<span class="tag t-off">全部模型</span>';
    var u=k.usage;
    var err=k.last_error?'<div class="err">'+esc(k.last_error)+'</div>':'';
    return '<tr><td><b>'+esc(k.label)+'</b>'+(k.note?'<div class="err">'+esc(k.note)+'</div>':'')+'</td>'+
      '<td class="mono">'+esc(k.protocol)+'</td>'+
      '<td>'+statusTag(k)+
      (k.protocols&&k.protocols.length?'<div><span class="tag">附加 '+esc(k.protocols.join(', '))+'</span></div>':'')+
      (k.priority?'<div><span class="tag t-off">优先级 '+k.priority+'</span></div>':'')+
      (k.group&&k.group!=='default'?'<div><span class="tag">组 '+esc(k.group)+'</span></div>':'')+
      (k.model_mapping&&Object.keys(k.model_mapping).length?'<div><span class="tag t-off">映射×'+Object.keys(k.model_mapping).length+'</span></div>':'')+
      err+'</td>'+
      '<td>'+models+'</td>'+
      '<td class="mono">'+u.requests+' / '+u.ok+' / '+u.failed+'<br>'+u.tokens_in+'&rarr;'+u.tokens_out+'</td>'+
      '<td class="mono">'+esc(k.key_hint)+'</td>'+
      '<td><div class="ops">'+
        '<button data-probe="'+esc(k.key_id)+'">探活</button>'+
        '<button data-edit="'+esc(k.key_id)+'">编辑</button>'+
        '<button data-toggle="'+esc(k.key_id)+'">'+(k.enabled?'禁用':'启用')+'</button>'+
        (k.consecutive_failures>0?'<button data-reset="'+esc(k.key_id)+'">复位熔断</button>':'')+
        '<button class="danger" data-del="'+esc(k.key_id)+'">删除</button>'+
      '</div></td></tr>';
  }).join('');
  document.getElementById('rows').innerHTML=rows||
    '<tr><td colspan="7" style="color:var(--muted)">还没有渠道，用上面的表单加一个。</td></tr>';

  document.getElementById('form-title').textContent=editing?('编辑渠道：'+editing.label):'添加渠道';
  document.getElementById('cancel').hidden=!editing;
}

function card(label,value){
  return '<div class="card"><span>'+esc(label)+'</span><b>'+esc(value)+'</b></div>';
}

function load(){
  api('GET','/api/state').then(function(s){
    state=s;
    if(document.getElementById('strategy').options.length===0){
      s.strategies.forEach(function(v){
        var o=document.createElement('option');o.value=v;o.textContent=v;
        document.getElementById('strategy').appendChild(o);});
      s.protocols.forEach(function(v){
        var o=document.createElement('option');o.value=v;o.textContent=v;
        document.getElementById('f-protocol').appendChild(o);
        var o2=document.createElement('option');o2.value=v;o2.textContent=v;
        document.getElementById('f-protocols').appendChild(o2);});
    }
    render();
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

function formBody(){
  return {
    label:document.getElementById('f-label').value.trim(),
    protocol:document.getElementById('f-protocol').value,
    protocols:[].slice.call(document.getElementById('f-protocols').selectedOptions)
      .map(function(o){return o.value;}),
    base_url:document.getElementById('f-base-url').value.trim(),
    api_key:document.getElementById('f-api-key').value,
    models_text:document.getElementById('f-models').value,
    mapping_text:document.getElementById('f-mapping').value,
    priority:parseInt(document.getElementById('f-priority').value,10)||0,
    group:document.getElementById('f-group').value.trim(),
    cost_multiplier:parseFloat(document.getElementById('f-cmul').value)||0,
    price_in_per_1k:parseFloat(document.getElementById('f-pin').value)||0,
    price_out_per_1k:parseFloat(document.getElementById('f-pout').value)||0,
    note:document.getElementById('f-note').value.trim()
  };
}

function clearForm(){
  ['f-label','f-base-url','f-api-key','f-models','f-mapping','f-group','f-cmul','f-pin','f-pout','f-priority','f-note'].forEach(function(id){
    document.getElementById(id).value='';});
  document.getElementById('f-models-pick').style.display='none';
  editing=null;render();
}

// ---- 从上游拉模型清单（POST /api/keys/<id>/models，只读不写） ----
document.getElementById('f-fetch-models').onclick=function(){
  if(!editing){toast('先保存渠道，再拉取模型清单',false);return;}
  var btn=this;btn.disabled=true;btn.textContent='拉取中…';
  api('POST','/api/keys/'+encodeURIComponent(editing.key_id)+'/models',{}).then(function(s){
    document.getElementById('f-models-count').textContent='渠道 '+s.label+'：'+(s.models||[]).length+' 个模型（勾选后点「应用选中」）';
    var inuse={};(s.in_use||[]).forEach(function(m){inuse[m]=1;});
    document.getElementById('f-models-list').innerHTML=(s.models||[]).map(function(m){
      return '<label style="display:block"><input type="checkbox" class="f-md-chk" value="'+esc(m)+'"'+(inuse[m]?' checked':'')+'> '+esc(m)+'</label>';
    }).join('');
    document.getElementById('f-models-pick').style.display='';
  }).catch(function(e){toast('拉取失败：'+e.message,false);})
  .then(function(){btn.disabled=false;btn.textContent='拉取模型';});
};
document.getElementById('f-models-all').onclick=function(){
  document.querySelectorAll('.f-md-chk').forEach(function(c){c.checked=true;});};
document.getElementById('f-models-none').onclick=function(){
  document.querySelectorAll('.f-md-chk').forEach(function(c){c.checked=false;});};
document.getElementById('f-models-close').onclick=function(){
  document.getElementById('f-models-pick').style.display='none';};
document.getElementById('f-models-apply').onclick=function(){
  var picked=[].slice.call(document.querySelectorAll('.f-md-chk:checked')).map(function(c){return c.value;});
  if(!picked.length){toast('没勾任何模型',false);return;}
  // 保留旧文本里带上下文窗口后缀的条目（m:1000000 这种），普通名直接平铺
  var old={};
  document.getElementById('f-models').value.split(',').forEach(function(seg){
    seg=seg.trim();if(!seg){return;}
    var m=seg.split(':')[0].trim();if(m){old[m]=seg;}
  });
  document.getElementById('f-models').value=picked.map(function(m){return old[m]||m;}).join(', ');
  toast('已写入模型栏（还未保存，点「保存」才生效）',true);
};

function startEdit(k){
  editing=k;
  document.getElementById('f-label').value=k.label;
  document.getElementById('f-protocol').value=k.protocol;
  document.getElementById('f-base-url').value=k.base_url;
  document.getElementById('f-api-key').value='';
  var selP=document.getElementById('f-protocols');
  [].slice.call(selP.options).forEach(function(o){o.selected=(k.protocols||[]).indexOf(o.value)>=0;});
  document.getElementById('f-models').value=k.models.map(function(m){
    var w=k.model_windows[m];return w?(m+':'+w):m;}).join(', ');
  document.getElementById('f-mapping').value=Object.keys(k.model_mapping||{}).map(function(p){
    return p+'='+k.model_mapping[p];}).join(', ');
  document.getElementById('f-group').value=k.group||'default';
  document.getElementById('f-cmul').value=k.cost_multiplier!=null?k.cost_multiplier:1;
  document.getElementById('f-pin').value=k.price_in_per_1k||0;
  document.getElementById('f-pout').value=k.price_out_per_1k||0;
  document.getElementById('f-priority').value=k.priority||0;
  document.getElementById('f-note').value=k.note||'';
  render();
  window.scrollTo({top:0,behavior:'smooth'});
}

document.getElementById('submit').onclick=function(){
  var body=formBody();
  if(!body.base_url){toast('Base URL 不能为空',false);return;}
  var req=editing
    ? api('PUT','/api/keys/'+encodeURIComponent(editing.key_id),body)
    : api('POST','/api/keys',body);
  req.then(function(s){state=s;clearForm();toast('已保存，网关会立刻生效',true);})
     .catch(function(e){toast('保存失败：'+e.message,false);});
};
document.getElementById('cancel').onclick=clearForm;
document.getElementById('refresh').onclick=load;
document.getElementById('save-settings').onclick=function(){
  api('PUT','/api/settings',{
    strategy:document.getElementById('strategy').value,
    failure_threshold:document.getElementById('threshold').value,
    cooldown_tiers:{
      plan:document.getElementById('tier-plan').value,
      soft:document.getElementById('tier-soft').value,
      err:document.getElementById('tier-err').value
    }
  }).then(function(s){state=s;render();toast('设置已保存',true);})
    .catch(function(e){toast('保存失败：'+e.message,false);});
};
document.getElementById('save-site').onclick=function(){
  api('PUT','/api/settings',{site_name:document.getElementById('site-name').value})
    .then(function(s){state=s;render();toast('站点名称已保存',true);})
    .catch(function(e){toast('保存失败：'+e.message,false);});
};

document.getElementById('rows').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  var key=state.keys.filter(function(k){
    return k.key_id===(b.dataset.probe||b.dataset.edit||b.dataset.toggle||
                      b.dataset.reset||b.dataset.del);})[0];
  if(!key){return;}
  if(b.dataset.edit){startEdit(key);return;}
  if(b.dataset.probe){
    b.disabled=true;b.textContent='探测中…';
    api('POST','/api/keys/'+encodeURIComponent(key.key_id)+'/probe',{})
      .then(function(r){
        toast(r.ok?('「'+r.label+'」正常，'+r.ms+'ms，回文：'+r.text)
                  :('「'+r.label+'」失败：'+r.error),r.ok);
        load();})
      .catch(function(e){toast('探活失败：'+e.message,false);})
      .then(function(){b.disabled=false;b.textContent='探活';});
    return;
  }
  if(b.dataset.toggle){
    api('PUT','/api/keys/'+encodeURIComponent(key.key_id),{enabled:!key.enabled})
      .then(function(s){state=s;render();}).catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.reset){
    api('PUT','/api/keys/'+encodeURIComponent(key.key_id),{reset_breaker:true})
      .then(function(s){state=s;render();toast('已复位熔断',true);})
      .catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.del){
    if(!confirm('删除渠道「'+key.label+'」？')){return;}
    api('DELETE','/api/keys/'+encodeURIComponent(key.key_id))
      .then(function(s){state=s;render();toast('已删除',true);})
      .catch(function(e){toast(e.message,false);});
  }
};

// ================================================================ 标签页与统一控制台

function switchTab(name){
  document.querySelectorAll('#tabs button').forEach(function(b){
    b.classList.toggle('active',b.dataset.tab===name);});
  document.querySelectorAll('.pane').forEach(function(p){
    p.style.display=(p.id==='pane-'+name)?'block':'none';});
  loadPane(name);
}

function loadPane(name){
  if(name==='clients'){loadClients();return;}
  if(name==='pool'){load();return;}
  if(name==='tokens'){loadTokens();return;}
  if(name==='policy'){loadPolicy();return;}
  if(name==='users'){loadUsers();return;}
  if(name==='extern'){loadExtern();return;}
  if(name==='requests'){loadRequests();return;}
  if(name==='usage'){loadUsage();return;}
  if(name==='newapi'){naInit();return;}
  if(name==='plugins'){loadPlugins();return;}
  if(name==='toip'){loadToip();return;}
  if(name==='theme'){loadTheme();return;}
  if(name==='audit'){loadAudit();return;}
  if(name==='models'){if(!MD_LOADED){loadModels();}else{renderModels();}return;}
  if(name==='server'){loadServer();loadMail();loadPeers();loadGuard();return;}
}


// 导航状态灯：绿=正常、黄=有渠道在冷却、红=无可用渠道
function navDots(){
  api('GET','/api/state').then(function(s){
    var keys=(s&&s.keys)||[];
    var total=keys.length, bad=0, cool=0;
    keys.forEach(function(k){
      var st=(k.state||k.status||'').toLowerCase();
      if(st.indexOf('cool')>=0||st.indexOf('冷却')>=0){cool++;} 
      if(st.indexOf('disabled')>=0||st.indexOf('trip')>=0){bad++;}
    });
    var level = (total===0||bad>=total) ? 'bad' : (cool>0||bad>0 ? 'warn' : 'ok');
    document.querySelectorAll('#tabs .dot').forEach(function(d){
      d.className='dot '+level;
    });
  }).catch(function(){});
}

document.querySelectorAll('#tabs button').forEach(function(b){
  if(!b.querySelector('.dot')){ var d=document.createElement('span'); d.className='dot'; b.insertBefore(d,b.firstChild); }
});
navDots();
setInterval(navDots, 15000);

document.getElementById('tabs').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  switchTab(b.dataset.tab);
};


// ---- 服务器状态 ----
function loadServer(){
  api('GET','/api/server/status').then(function(d){
    var rows=[
      ['版本', d.version||''],
      ['PID', d.pid],
      ['Python', d.python],
      ['平台', d.platform],
      ['运行时长', d.uptime_s==null?'-':Math.floor(d.uptime_s/3600)+' 小时 '+Math.floor(d.uptime_s%3600/60)+' 分'],
      ['启动时间', d.started_at?new Date(d.started_at*1000).toLocaleString():'-'],
      ['上次服务中断', d.last_interrupt_at?new Date(d.last_interrupt_at*1000).toLocaleString():'-'],
      ['线程数', d.threads],
      ['负载(1m)', d.load1==null?'不可用（Windows 无 getloadavg）':d.load1],
      ['进程内存', (d.memory&&d.memory.rss_mb!=null)?d.memory.rss_mb+' MB':'不可用（未装 psutil）'],
      ['系统内存', (d.memory&&d.memory.system_used_pct!=null)?d.memory.system_used_pct+'%':'不可用'],
      ['数据盘', (d.disk&&d.disk.total_gb!=null)?(d.disk.free_gb+' / '+d.disk.total_gb+' GB 可用（已用 '+d.disk.used_pct+'%）'):'读取失败'],
      ['数据目录', d.data?(d.data.home+'（'+d.data.size_mb+' MB / '+d.data.files+' 文件）'):''],
      ['号池 Key', d.pool_keys]
    ];
    document.getElementById('sv-rows').innerHTML=rows.map(function(r){
      return '<tr><td>'+r[0]+'</td><td>'+r[1]+'</td></tr>';}).join('');
  }).catch(function(e){
    document.getElementById('sv-rows').innerHTML='<tr><td colspan="2">读取失败：'+e.message+'</td></tr>';
  });
}

// ---- new-api 账单（管理员功能） ----

function naInit(){
  var s=document.getElementById('na-start'), e=document.getElementById('na-end');
  if(!e.value){e.value=new Date().toISOString().slice(0,10);}
  if(!s.value){s.value=new Date(Date.now()-29*864e5).toISOString().slice(0,10);}
  loadFeatures();
  loadProviders();
}
function naFmt(v){return (v==null)?'—':(Math.round(v*10000)/10000);}
function renderNewApi(s){
  var unit=s.unit||'USD';
  var rows=[['总额度',naFmt(s.hard_limit)+' '+unit],
            ['已用',naFmt(s.used)+' '+unit],
            ['剩余',naFmt(s.remaining)+' '+unit]];
  var body=rows.map(function(r){
    return '<tr><td>'+esc(r[0])+'</td><td class="mono">'+esc(r[1])+'</td></tr>';}).join('');
  var groups=(s.groups?JSON.stringify(s.groups):'—');
  document.getElementById('na-out').innerHTML=
    '<div style="overflow-x:auto"><table><thead><tr><th>项</th><th>值</th></tr></thead><tbody>'+body+'</tbody></table></div>'+
    '<p class="hint">单位 <b>'+esc(unit)+'</b>（站点 quota_display_type）；已用 = total_usage / 100（分→元）。'+
    '<br>分组倍率：<code>'+esc(groups)+'</code>'+
    (s.model_count!=null?('　模型数：'+s.model_count):'')+'</p>';
}
document.getElementById('na-load').onclick=function(){
  var msg=document.getElementById('na-msg');
  msg.textContent='查询中…'; document.getElementById('na-out').innerHTML='';
  api('POST','/api/newapi',{
    base_url:document.getElementById('na-base').value.trim(),
    api_key:document.getElementById('na-key').value,
    start_date:document.getElementById('na-start').value,
    end_date:document.getElementById('na-end').value
  }).then(function(s){msg.textContent='';renderNewApi(s);})
    .catch(function(e){msg.textContent='失败：'+e.message;});
};
document.getElementById('na-cost').onclick=function(){
  var msg=document.getElementById('na-cost-msg'); msg.textContent='查询中…';
  api('POST','/api/newapi/cost',{
    base_url:document.getElementById('na-base').value.trim(),
    api_key:document.getElementById('na-key').value,
    request_id:document.getElementById('na-rid').value.trim()
  }).then(function(s){msg.textContent='成本：'+JSON.stringify(s.result);})
    .catch(function(e){msg.textContent='失败：'+e.message;});
};

function loadProviders(){
  var box=document.getElementById('pv-list'); if(!box) return;
  api('GET','/api/providers').then(function(list){
    box.innerHTML=list.map(function(p){
      return '<div class="row" data-pv="'+p.key+'" style="align-items:center">'
        +'<label style="flex-direction:row;align-items:center;gap:6px;min-width:170px">'
        +'<input type="checkbox" class="pv-check" data-key="'+p.key+'"> '+esc(p.label)+'</label>'
        +'<input class="pv-base" placeholder="'+esc(p.base||'https://站点域名')+'" style="min-width:220px">'
        +'<input class="pv-key" type="password" placeholder="API Key" style="min-width:200px">'
        +'<span class="hint">'+esc((p.protocols||[]).join(' / '))+(p.has_balance?'':' · 无余额接口')+'</span>'
        +'</div>';
    }).join('');
  }).catch(function(){});
}
document.getElementById('pv-run').onclick=function(){
  var msg=document.getElementById('pv-msg'), out=document.getElementById('pv-out');
  var rows=[].slice.call(document.querySelectorAll('#pv-list [data-pv]')).filter(function(r){
    return r.querySelector('.pv-check').checked;});
  if(!rows.length){msg.textContent='先勾选服务商';return;}
  msg.textContent='测试 '+rows.length+' 家…'; out.innerHTML='';
  Promise.all(rows.map(function(r){
    var key=r.getAttribute('data-pv');
    return api('POST','/api/probe',{provider:key,
      api_key:r.querySelector('.pv-key').value,
      base_url:r.querySelector('.pv-base').value.trim()})
      .then(function(res){return {res:res};})
      .catch(function(e){return {err:e.message,key:key};});
  })).then(function(all){
    msg.textContent='';
    out.innerHTML='<div style="overflow-x:auto"><table><thead><tr>'
      +'<th>服务商</th><th>模型</th><th>余额</th><th>耗时</th><th>备注</th></tr></thead><tbody>'
      + all.map(function(x){
          if(x.err){return '<tr><td>'+esc(x.key)+'</td><td colspan="4">'+esc(x.err)+'</td></tr>';}
          var r=x.res;
          var bal=r.balance? (r.balance.amount+' '+r.balance.currency)
                           : (r.balance_error? '—（'+esc(r.balance_error)+'）' : '—');
          return '<tr><td>'+esc(r.label)+'</td><td>'+r.models+'</td><td>'+esc(bal)+'</td>'
            +'<td>'+r.elapsed_ms+'ms</td><td>'+esc(r.error||r.base_url)+'</td></tr>';
        }).join('')+'</tbody></table></div>';
  });
};

function loadFeatures(){
  api('GET','/api/features').then(function(f){
    var cb=document.getElementById('feat-billing');
    if(cb){cb.checked=!!f.billing_enabled;}
    var pc=document.getElementById('feat-pricing');
    if(pc){pc.checked=!!f.pricing_enabled;}
  }).catch(function(){});
}
document.getElementById('feat-save').onclick=function(){
  var msg=document.getElementById('feat-msg'); msg.textContent='保存中…';
  api('POST','/api/features',{billing_enabled:document.getElementById('feat-billing').checked,
    pricing_enabled:document.getElementById('feat-pricing').checked})
    .then(function(f){msg.textContent='已保存（下一请求生效）';})
    .catch(function(e){msg.textContent='失败：'+e.message;});
};

// ---- 客户端总览 ----

function sourceTag(src){
  return src==='app'
    ?'<span class="tag t-app">App 客户端</span>'
    :'<span class="tag t-api">直连 API</span>';
}

function loadClients(){
  api('GET','/api/clients').then(function(s){
    var w=s.summary;
    document.getElementById('cl-cards').innerHTML=
      card('App 设备',w.app_devices)+card('直连来源',w.api_sources)+
      card('在线（2 分钟内）',w.online)+card('今日请求',w.today_requests)+
      card('其中 App 流量',w.app_requests_today);
    var rows=s.clients.map(function(c){
      var isApp=c.source==='app';
      var who=isApp
        ?'<b>'+esc(c.user||'—')+'</b><div class="err">'+esc(c.token)+'</div>'
        :'<b>'+esc(c.token)+'</b><div class="err">直连 API，无客户端身份</div>';
      var device=isApp?esc(c.device||'—'):'<span style="color:var(--muted)">—</span>';
      var did=isApp?'<span class="mono" style="color:var(--muted)">'+esc(c.device_id||'—')+'</span>'
        :'<span style="color:var(--muted)">—</span>';
      var ver=isApp?(c.ver?esc(c.ver):'<span style="color:var(--muted)">—</span>')
        :'<span style="color:var(--muted)">—</span>';
      var online=c.online?'<span class="dot on"></span>在线':'<span class="dot off"></span>离线';
      var last=c.last_ts?new Date(c.last_ts*1000).toLocaleString():'-';
      return '<tr><td>'+sourceTag(c.source)+'</td>'+
        '<td>'+who+'</td>'+
        '<td>'+device+'</td>'+
        '<td>'+did+'</td>'+
        '<td>'+ver+'</td>'+
        '<td class="mono">'+esc(c.last_ip||'-')+'</td>'+
        '<td>'+online+'</td>'+
        '<td class="mono"><b>'+(c.today||0)+'</b></td>'+
        '<td class="mono">'+(c.total||0)+'（'+(c.failed||0)+'）</td>'+
        '<td class="mono">'+(c.tokens_in||0)+'&rarr;'+(c.tokens_out||0)+'</td>'+
        '<td>'+(c.top_models&&c.top_models.length?esc(c.top_models.join(', ')):'<span style="color:var(--muted)">—</span>')+'</td>'+
        '<td class="mono">'+esc(last)+'</td></tr>';
    }).join('');
    document.getElementById('cl-rows').innerHTML=rows||
      '<tr><td colspan="12" style="color:var(--muted)">还没有任何请求流量。</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

// ---- 用户 / 兑换码 ----

function loadUsers(){
  api('GET','/api/users').then(function(s){
    document.getElementById('u-register').value=s.allow_register?'1':'0';
    document.getElementById('u-default').value=s.default_quota;
    document.getElementById('u-price-in').value=s.price_in_per_1k;
    document.getElementById('u-price-out').value=s.price_out_per_1k;
    document.getElementById('u-peak-hours').value=(s.peak_hours||[]).join(',');
    document.getElementById('u-peak-mult').value=s.peak_multiplier!=null?s.peak_multiplier:1;
    document.getElementById('u-groups').value=Object.keys(s.groups).map(function(g){
      return g+'='+s.groups[g];}).join(', ');
    var rows=s.users.map(function(u){
      var st=u.enabled?'<span class="tag t-ok">启用</span>':'<span class="tag t-off">禁用</span>';
      var quota=u.quota<0?'<span class="tag t-ok">不限</span>':(u.quota+' / '+u.used+' 点');
      var ops='<button data-ua="'+esc(u.user_id)+'" data-cur="'+(u.quota<0?-1:u.quota)+'">发额度</button>'+
          '<button data-ut="'+esc(u.user_id)+'">'+(u.enabled?'禁用':'启用')+'</button>'+
          '<button data-up="'+esc(u.user_id)+'">改密</button>';
      ops+='<button data-usc="'+esc(u.user_id)+'">设置权限</button>';
      ops+='<button class="danger" data-ud="'+esc(u.user_id)+'">删除</button>';
      return '<tr><td><b>'+esc(u.username)+'</b>'+(u.role==='admin'?' <span class="tag t-warn">管理员</span>':'')+
        (u.extern_source?' <span class="tag t-off">外部库 '+esc(u.extern_source)+'</span>':'')+
        (u.note?'<div class="err">'+esc(u.note)+'</div>':'')+'</td>'+
        '<td>'+st+'</td><td>'+esc(u.group)+'</td><td class="mono">'+quota+'</td>'+
        '<td><div class="ops">'+ops+'</div></td></tr>';
    }).join('');
    document.getElementById('u-rows').innerHTML=rows||
      '<tr><td colspan="5" style="color:var(--muted)">还没有用户。</td></tr>';
    api('GET','/api/codes').then(function(cs){
      document.getElementById('c-rows').innerHTML=cs.codes.map(function(c){
        var st=c.used_by?'<span class="tag t-off">已用（'+esc(c.used_by)+'）</span>':'<span class="tag t-ok">有效</span>';
        return '<tr><td class="mono">'+esc(c.code)+'</td><td class="mono">'+c.credits+' 点</td><td>'+st+'</td></tr>';
      }).join('')||'<tr><td colspan="3" style="color:var(--muted)">还没有兑换码。</td></tr>';
    }).catch(function(){});
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

document.getElementById('u-save-settings').onclick=function(){
  var groups={};
  document.getElementById('u-groups').value.split(',').forEach(function(p){
    var kv=p.split('=');if(kv.length===2&&kv[0].trim()){groups[kv[0].trim()]=parseFloat(kv[1])||0;}});
  api('PUT','/api/users',{
    allow_register:document.getElementById('u-register').value==='1',
    default_quota:parseInt(document.getElementById('u-default').value,10)||0,
    price_in_per_1k:parseFloat(document.getElementById('u-price-in').value)||0,
    price_out_per_1k:parseFloat(document.getElementById('u-price-out').value)||0,
    groups:groups,
    peak_hours:document.getElementById('u-peak-hours').value.split(',').map(function(x){return parseInt(x.trim(),10);}).filter(function(x){return x>=0&&x<=23;}),
    peak_multiplier:parseFloat(document.getElementById('u-peak-mult').value)||1
  }).then(function(){toast('计费规则已保存，网关热加载生效',true);})
    .catch(function(e){toast('保存失败：'+e.message,false);});
};

document.getElementById('u-add').onclick=function(){
  var body={username:document.getElementById('u-name').value.trim(),
    password:document.getElementById('u-pass').value,
    group:document.getElementById('u-group').value.trim()};
  var q=parseInt(document.getElementById('u-quota').value,10);
  if(!isNaN(q)){body.quota=q;}
  api('POST','/api/users',body).then(function(){toast('用户已创建',true);loadUsers();})
    .catch(function(e){toast('创建失败：'+e.message,false);});
};

// ---- 外部用户库 ----
var X_EDIT=null;
function xGet(id){return document.getElementById(id);}
function xVal(id){return xGet(id).value.trim();}
function xStatusTag(srcId,st){
  var s=st[srcId]||{};
  if(!s.last_at){return '<span class="tag t-off">未使用</span>';}
  if(s.last_ok){return '<span class="tag t-ok">正常 '+(s.last_ms?s.last_ms+'ms':'')+'</span>';}
  return '<span class="tag t-err">失败×'+(s.fails||1)+'</span><div class="err">'+esc(s.last_reason||'')+'</div>';
}
function loadExtern(){
  api('GET','/api/extern').then(function(s){
    window.__extern=s;
    xGet('x-shadow').textContent=s.shadow_users||0;
    var modes=s.modes||['validate','sync'];
    var methods=s.methods||['POST','GET'];
    var srcs=s.sources||[];
    if(!xGet('x-mode').options.length){
      xGet('x-mode').innerHTML=modes.map(function(m){
        return '<option value="'+esc(m)+'">'+(m==='sync'?'sync（拉全量）':'validate（登录校验）')+'</option>';
      }).join('');
      xGet('x-method').innerHTML=methods.map(function(m){
        return '<option value="'+esc(m)+'">'+esc(m)+'</option>';
      }).join('');
    }
    xGet('x-rows').innerHTML=srcs.map(function(src){
      var ops='<button data-xe="'+esc(src.source_id)+'">编辑</button>'+
        '<button data-xt="'+esc(src.source_id)+'">测试</button>';
      if(src.mode==='sync'){ops+='<button data-xs="'+esc(src.source_id)+'">同步</button>';}
      ops+='<button class="danger" data-xd="'+esc(src.source_id)+'">删除</button>';
      return '<tr><td><b>'+esc(src.label||src.source_id)+'</b>'+
        (src.authoritative?' <span class="tag t-warn">权威</span>':'')+
        '<div class="mono" style="color:var(--muted)">'+esc(src.source_id)+'</div></td>'+
        '<td>'+esc(src.mode)+'</td><td class="mono" style="word-break:break-all">'+esc(src.endpoint)+'</td>'+
        '<td>'+src.cache_ttl+'s</td><td>'+xStatusTag(src.source_id,s.status||{})+'</td>'+
        '<td><div class="ops">'+ops+'</div></td></tr>';
    }).join('')||'<tr><td colspan="6" style="color:var(--muted)">还没有外部源。</td></tr>';
    var cur=xGet('x-test-src').value;
    xGet('x-test-src').innerHTML=srcs.map(function(src){
      return '<option value="'+esc(src.source_id)+'"'+(src.source_id===cur?' selected':'')+'>'+
        esc(src.label||src.source_id)+'</option>';
    }).join('')||'<option value="">（先建一个源）</option>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
function clearExternForm(){
  X_EDIT=null;
  ['x-label','x-endpoint','x-auth-header','x-auth-value','x-uf','x-pf','x-ok','x-okv',
   'x-id','x-name','x-group','x-quota','x-enabled','x-list'].forEach(function(id){xGet(id).value='';});
  xGet('x-ttl').value=60;xGet('x-timeout').value=6;xGet('x-authz').value='0';
  xGet('x-mode').value='validate';xGet('x-method').value='POST';
  xGet('x-msg').textContent='';
}
xGet('x-save').onclick=function(){
  var body={
    mode:xVal('x-mode'),method:xVal('x-method'),
    label:xVal('x-label'),endpoint:xVal('x-endpoint'),
    timeout:parseFloat(xVal('x-timeout'))||6,
    cache_ttl:parseInt(xVal('x-ttl'),10)||0,
    authoritative:xVal('x-authz')==='1',
    auth_header:xVal('x-auth-header'),auth_value:xVal('x-auth-value'),
    username_field:xVal('x-uf')||'username',password_field:xVal('x-pf')||'password',
    ok_field:xVal('x-ok'),ok_value:xVal('x-okv'),
    id_field:xVal('x-id'),name_field:xVal('x-name'),
    group_field:xVal('x-group'),quota_field:xVal('x-quota'),
    enabled_field:xVal('x-enabled'),list_path:xVal('x-list')
  };
  if(X_EDIT){body.source_id=X_EDIT;}
  api('POST','/api/extern',body).then(function(s){
    toast('已保存（网关下个请求即热加载）',true);
    window.__extern=s;
    var keep=X_EDIT;loadExtern();
    if(!keep){clearExternForm();}
  }).catch(function(e){xGet('x-msg').textContent=e.message;toast('保存失败：'+e.message,false);});
};
xGet('x-cancel').onclick=clearExternForm;
xGet('x-rows').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  if(b.dataset.xe){
    var s=(window.__extern||{}).sources||[];
    var src=s.filter(function(x){return x.source_id===b.dataset.xe;})[0];if(!src){return;}
    X_EDIT=src.source_id;
    xGet('x-label').value=src.label||'';
    xGet('x-endpoint').value=src.endpoint||'';
    xGet('x-mode').value=src.mode||'validate';
    xGet('x-method').value=src.method||'POST';
    xGet('x-ttl').value=src.cache_ttl;
    xGet('x-timeout').value=src.timeout;
    xGet('x-authz').value=src.authoritative?'1':'0';
    xGet('x-auth-header').value=src.auth_header||'';
    xGet('x-auth-value').value='';  // 永不回显
    xGet('x-uf').value=src.username_field||'';
    xGet('x-pf').value=src.password_field||'';
    xGet('x-ok').value=src.ok_field||'';
    xGet('x-okv').value=src.ok_value||'';
    xGet('x-id').value=src.id_field||'';
    xGet('x-name').value=src.name_field||'';
    xGet('x-group').value=src.group_field||'';
    xGet('x-quota').value=src.quota_field||'';
    xGet('x-enabled').value=src.enabled_field||'';
    xGet('x-list').value=src.list_path||'';
    xGet('x-msg').textContent='编辑中：'+src.source_id+'（出站头值留空 = 不改）';
    return;
  }
  if(b.dataset.xd){
    if(!confirm('删除外部源「'+b.dataset.xd+'」？影子账号会保留（只是不再走它登录）')){return;}
    api('DELETE','/api/extern/'+encodeURIComponent(b.dataset.xd))
      .then(function(){toast('已删除',true);clearExternForm();loadExtern();})
      .catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.xt){
    xGet('x-test-src').value=b.dataset.xt;
    xGet('x-test-user').focus();
    return;
  }
  if(b.dataset.xs){
    api('POST','/api/extern/sync',{source_id:b.dataset.xs}).then(function(s){
      var t=s.stats||{};
      toast('同步完成：新增 '+(t.created||0)+'，更新 '+(t.updated||0)+'，停用 '+(t.disabled||0),true);
      loadExtern();
    }).catch(function(e){toast('同步失败：'+e.message,false);});
    return;
  }
};
xGet('x-test').onclick=function(){
  var sid=xGet('x-test-src').value;
  if(!sid){toast('先建一个源',false);return;}
  var out=xGet('x-test-out');
  out.textContent='测试中…';
  api('POST','/api/extern/test',{source_id:sid,
    username:xVal('x-test-user'),password:xGet('x-test-pass').value})
    .then(function(s){
      if(!s.ok||s.passed===false){
        out.textContent='未通过：'+(s.reason||'未知原因');
        return;
      }
      out.textContent='通过　用户ID='+(s.user_id||'（空！字段映射可能不对）')+
        '　昵称='+(s.name||'-')+'　分组='+(s.group||'-')+
        '　额度='+(s.quota===null||s.quota===undefined?'-':s.quota)+
        '　启用='+(s.enabled===false?'否':'是');
    })
    .catch(function(e){out.textContent='失败：'+e.message;});
};
clearExternForm();

// ---- 权限设置弹层（仅管理员账号）----
var USC_LABELS={};
(function(){
  var box=document.createElement('div');
  box.id='usc-mask';
  box.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.4);display:none;align-items:center;justify-content:center;z-index:99';
  box.innerHTML='<div style="background:var(--bg,#fff);color:var(--fg,#111);padding:16px;border-radius:8px;min-width:320px;max-height:80vh;overflow:auto">'+
    '<h3 style="margin:0 0 8px">权限设置</h3><div id="usc-list"></div>'+
    '<div style="margin-top:12px;text-align:right"><button id="usc-cancel">取消</button> <button id="usc-save" class="primary">保存</button></div></div>';
  document.body.appendChild(box);
  var target='';
  window.openScopes=function(userId,cur){
    target=userId;
    var roles=[['user','普通用户'],['vip','VIP（队列优待）'],['admin','管理员']];
    document.getElementById('usc-list').innerHTML=roles.map(function(pair){
      return '<label style="display:block;margin:4px 0"><input type="radio" name="usc-role" value="'+pair[0]+'"'+
        (cur===pair[0]?' checked':'')+'/> '+pair[1]+'（'+pair[0]+'）</label>';
    }).join('');
    box.style.display='flex';
  };
  document.getElementById('usc-cancel').onclick=function(){box.style.display='none';};
  document.getElementById('usc-save').onclick=function(){
    var picked=(document.querySelector('#usc-list input:checked')||{}).value||'';
    api('PUT','/api/users/'+encodeURIComponent(target),{role:picked})
      .then(function(){box.style.display='none';toast('角色已更新（该账号需重新登录生效）',true);loadUsers();})
      .catch(function(e){toast(e.message,false);});
  };
})();

document.getElementById('u-rows').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  if(b.dataset.ua){
    var add=prompt('给该用户发多少点？（当前 '+(b.dataset.cur==='-1'?'不限':b.dataset.cur)+'，负数=扣减，-1=改为不限量）');
    if(add===null){return;}
    if(add==='-1'){api('PUT','/api/users/'+encodeURIComponent(b.dataset.ua),{quota:-1}).then(loadUsers);return;}
    api('PUT','/api/users/'+encodeURIComponent(b.dataset.ua),{add_quota:parseInt(add,10)||0})
      .then(loadUsers).catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.ut){
    api('GET','/api/users').then(function(s){
      var u=s.users.filter(function(x){return x.user_id===b.dataset.ut;})[0];
      api('PUT','/api/users/'+encodeURIComponent(b.dataset.ut),{enabled:!(u&&u.enabled)}).then(loadUsers);
    });
    return;
  }
  if(b.dataset.up){
    var np=prompt('为该用户设置新密码（至少 8 位）：');
    if(np===null){return;}
    if(np.length<8){toast('密码至少 8 位',false);return;}
    api('PUT','/api/users/'+encodeURIComponent(b.dataset.up),{password:np})
      .then(function(){toast('密码已重置',true);loadUsers();})
      .catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.usc){
    api('GET','/api/users').then(function(s){
      var u=s.users.filter(function(x){return x.user_id===b.dataset.usc;})[0];
      window.openScopes(b.dataset.usc,u.role||'user');
    });
    return;
  }
  if(b.dataset.ud){
    if(!confirm('删除该用户？其 API Key 不再计费（余额不退）。')){return;}
    api('DELETE','/api/users/'+encodeURIComponent(b.dataset.ud)).then(loadUsers)
      .catch(function(e){toast(e.message,false);});
  }
};

document.getElementById('c-gen').onclick=function(){
  api('POST','/api/codes',{
    count:parseInt(document.getElementById('c-count').value,10)||1,
    credits:parseInt(document.getElementById('c-credits').value,10)||100
  }).then(function(s){
    document.getElementById('c-new').textContent=s.codes.map(function(c){return c.code;}).join('\n');
    toast('已生成（只显示这一次）',true);loadUsers();
  }).catch(function(e){toast('生成失败：'+e.message,false);});
};

// ---- 令牌 ----

function loadTokens(){
  // 用户列表与令牌并行取：所属用户下拉 / 筛选都要用 user_id → 用户名 映射。
  Promise.all([
    api('GET','/api/tokens'),
    api('GET','/api/users').catch(function(){return {users:[]};})
  ]).then(function(rs){
    var s=rs[0], users=rs[1].users||[];
    window.__tokens=s.tokens;
    window.__users={};
    users.forEach(function(u){window.__users[u.user_id]=u.username||u.user_id;});
    function fillSel(id, keys, blank, pick){
      var el=document.getElementById(id); var cur=el.value;
      el.innerHTML='<option value="">'+blank+'</option>'+
        keys.sort().map(function(k){
          return '<option'+(k===cur?' selected':'')+'>'+esc(pick?pick(k):k)+'</option>';}).join('');
      return el.value;
    }
    var groups={}; var cgs={};
    s.tokens.forEach(function(t){
      groups[t.group||'default']=1;
      if(t.channel_group){cgs[t.channel_group]=1;}
    });
    var userKeys=users.map(function(u){return u.user_id;});
    var wantedG=fillSel('t-filter',Object.keys(groups),'全部分组');
    var wantedU=fillSel('t-filter-user',userKeys,'全部用户',function(k){return window.__users[k]||k;});
    var wantedC=fillSel('t-filter-cg',Object.keys(cgs),'全部渠道组');
    var wantedS=document.getElementById('t-filter-scope').value;
    var wantedSt=document.getElementById('t-filter-state').value;
    var q=document.getElementById('t-filter-q').value.trim().toLowerCase();
    // 所属用户下拉只与编辑表单相关：保持当前选中（无主为默认）
    var tuser=document.getElementById('t-user'); var curU=tuser.value;
    tuser.innerHTML='<option value="">无主（设备令牌）</option>'+
      users.map(function(u){
        return '<option value="'+esc(u.user_id)+'"'+(u.user_id===curU?' selected':'')+'>'
          +esc(u.username||u.user_id)+'</option>';}).join('');
    var rows=s.tokens.filter(function(t){
      if(wantedG&&(t.group||'default')!==wantedG){return false;}
      if(wantedU&&(t.user_id||'')!==wantedU){return false;}
      if(wantedC&&(t.channel_group||'')!==wantedC){return false;}
      if(wantedS&&t.scope!==wantedS){return false;}
      if(wantedSt==='on'&&!t.enabled){return false;}
      if(wantedSt==='off'&&t.enabled){return false;}
      if(q){
        var hay=[t.name,t.note,t.token_hint,(window.__users[t.user_id]||'')].join(' ').toLowerCase();
        if(hay.indexOf(q)<0){return false;}
      }
      return true;
    }).map(function(t){
      var state=t.enabled?'<span class="tag t-ok">启用</span>':'<span class="tag t-off">已禁用</span>';
      var usage=t.usage;
      var scopeTag=t.scope==='test'
        ?'<span class="tag t-warn">test·合成</span>'
        :'<span class="tag t-ok">normal</span>';
      var groupTag='<span class="tag t-api">'+esc(t.group||'default')+'</span>';
      var channelTag=t.channel_group
        ?'<span class="tag t-ok">'+esc(t.channel_group)+'</span>'
        :'<span style="color:var(--muted)">不限</span>';
      var limits=[];
      if(t.rpm){limits.push(t.rpm+'/分');}
      if(t.daily_requests){limits.push(t.daily_requests+'/天');}
      if(t.expires_at){limits.push('至 '+new Date(t.expires_at*1000).toLocaleDateString());}
      var limitText=limits.length?esc(limits.join(' + ')):'<span class="tag t-off">不限</span>';
      var seen=[];
      if(usage.last_user){seen.push(esc(usage.last_user));}
      if(usage.last_device){seen.push(esc(usage.last_device));}
      if(usage.last_ver){seen.push('v'+esc(usage.last_ver));}
      if(usage.last_device_id){seen.push('<span class="mono">'+esc(usage.last_device_id)+'</span>');}
      if(usage.last_ip){seen.push('<span class="mono">'+esc(usage.last_ip)+'</span>');}
      var seenText=seen.length?seen.join('<br>'):'<span style="color:var(--muted)">无客户端身份</span>';
      var userCell=window.__users[t.user_id]
        ?'<span class="tag t-ok">'+esc(window.__users[t.user_id])+'</span>'
        :'<span style="color:var(--muted)">无主</span>';
      return '<tr><td><b>'+esc(t.name)+'</b>'+(t.note?'<div class="err">'+esc(t.note)+'</div>':'')+'</td>'+
        '<td>'+userCell+'</td>'+
        '<td>'+groupTag+'</td>'+
        '<td>'+channelTag+'</td>'+
        '<td>'+state+'</td>'+
        '<td>'+scopeTag+'</td>'+
        '<td>'+(t.models.length?esc(t.models.join(', ')):'<span class="tag t-off">不限制</span>')+'</td>'+
        '<td>'+limitText+'</td>'+
        '<td class="mono">'+usage.requests+'（败 '+usage.failed+'）<br>'+usage.tokens_in+'&rarr;'+usage.tokens_out+'</td>'+
        '<td>'+seenText+'</td>'+
        '<td class="mono">'+esc(t.token_hint)+'</td>'+
        '<td><div class="ops">'+
          '<button data-te="'+esc(t.token_id)+'">编辑</button>'+
          '<button data-tt="'+esc(t.token_id)+'">'+(t.enabled?'禁用':'启用')+'</button>'+
          '<button class="danger" data-td="'+esc(t.token_id)+'">吊销</button>'+
        '</div></td></tr>';
    }).join('');
    document.getElementById('t-rows').innerHTML=rows||
      '<tr><td colspan="12" style="color:var(--muted)">没有匹配的令牌（调整筛选，或用上面的表单发放）。</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

// 筛选控件一变就重拉列表（列表接口很轻，且下拉选项构建会保留当前选中值）
['t-filter','t-filter-user','t-filter-cg','t-filter-scope','t-filter-state'].forEach(function(id){
  document.getElementById(id).addEventListener('change',loadTokens);
});
document.getElementById('t-filter-q').addEventListener('input',loadTokens);

document.getElementById('t-add').onclick=function(){
  var name=document.getElementById('t-name').value.trim();
  if(!name){toast('设备名不能为空',false);return;}
  var payload={
    group:document.getElementById('t-group').value.trim(),
    channel_group:document.getElementById('t-channel-group').value.trim(),
    user_id:document.getElementById('t-user').value,
    models_text:document.getElementById('t-models').value,
    scope:document.getElementById('t-scope').value,
    rpm:parseInt(document.getElementById('t-rpm').value,10)||0,
    quota_tokens:parseInt(document.getElementById('t-quota').value,10)||0,
    allow_self_query:document.getElementById('t-selfquery').checked,
    allow_passthrough:document.getElementById('t-passthrough').checked,
    daily_requests:parseInt(document.getElementById('t-daily').value,10)||0,
    days:parseInt(document.getElementById('t-days').value,10)||0,
    note:document.getElementById('t-note').value.trim()
  };
  if(window.__editing){
    // 更新态：设备名不可改（改名会丢身份连续性），其余热改，下一请求即生效
    api('PUT','/api/tokens/'+encodeURIComponent(window.__editing),payload).then(function(){
      toast('已保存修改（下一请求即生效）',true);
      resetTokenForm();loadTokens();
    }).catch(function(e){toast('保存失败：'+e.message,false);});
    return;
  }
  payload.name=name;
  api('POST','/api/tokens',payload).then(function(s){
    document.getElementById('t-new').style.display='';
    document.getElementById('t-new-token').textContent=s.token;
    toast('令牌已发放（明文只显示这一次）',true);
    resetTokenForm();
    loadTokens();
  }).catch(function(e){toast('发放失败：'+e.message,false);});
};

document.getElementById('t-rows').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  var list=window.__tokens||[];
  var key=b.dataset.tt||b.dataset.td||b.dataset.te;
  var rec=list.filter(function(t){return t.token_id===key;})[0];
  if(!rec){return;}
  if(b.dataset.te){
    // 编辑：把当前值灌进表单，切到「更新」态（渠道组/分组/模型/限额都能热改）
    window.__editing=rec.token_id;
    document.getElementById('t-name').value=rec.name;
    document.getElementById('t-name').disabled=true;
    document.getElementById('t-group').value=rec.group||'default';
    document.getElementById('t-channel-group').value=rec.channel_group||'';
    document.getElementById('t-user').value=rec.user_id||'';
    document.getElementById('t-models').value=(rec.models||[]).join(',');
    document.getElementById('t-scope').value=rec.scope||'normal';
    document.getElementById('t-rpm').value=rec.rpm||0;
    document.getElementById('t-quota').value=rec.quota_tokens||0;
    document.getElementById('t-selfquery').checked=rec.allow_self_query!==false;
    document.getElementById('t-passthrough').checked=!!rec.allow_passthrough;
    document.getElementById('t-daily').value=rec.daily_requests||0;
    document.getElementById('t-days').value=0;
    document.getElementById('t-note').value=rec.note||'';
    document.getElementById('t-add').textContent='保存修改';
    document.getElementById('t-cancel').hidden=false;
    document.getElementById('t-new').style.display='none';
    document.getElementById('pane-tokens').scrollIntoView({behavior:'smooth'});
    return;
  }
  if(b.dataset.tt){
    api('PUT','/api/tokens/'+encodeURIComponent(rec.token_id),{enabled:!rec.enabled})
      .then(loadTokens).catch(function(e){toast(e.message,false);});
    return;
  }
  if(b.dataset.td){
    if(!confirm('吊销令牌「'+rec.name+'」？该设备会立刻 401。')){return;}
    api('DELETE','/api/tokens/'+encodeURIComponent(rec.token_id))
      .then(loadTokens).catch(function(e){toast(e.message,false);});
  }
};

function resetTokenForm(){
  window.__editing=null;
  ['t-name','t-group','t-channel-group','t-models','t-note'].forEach(function(id){
    var el=document.getElementById(id);el.value='';el.disabled=false;});
  document.getElementById('t-user').value='';
  document.getElementById('t-scope').value='normal';
  ['t-rpm','t-daily','t-days'].forEach(function(id){document.getElementById(id).value='';});
  document.getElementById('t-add').textContent='发放';
  document.getElementById('t-cancel').hidden=true;
}

document.getElementById('t-cancel').onclick=resetTokenForm;

// ---- 接入策略（拉黑 / 优先队列） ----

function policyEntryRow(kind,value,e){
  var state=e.blocked?'<span class="tag t-bad">已拉黑</span>'
    :e.priority?'<span class="tag t-ok">优先队列</span>':'<span class="tag t-off">无动作</span>';
  return '<tr><td class="mono">'+esc(value)+'</td><td>'+state+'</td>'+
    '<td>'+esc(e.note||'')+'</td>'+
    '<td><div class="ops">'+
      '<button data-pk="'+esc(kind)+'" data-pv="'+esc(value)+'" data-act="remove">移除</button>'+
    '</div></td></tr>';
}

function loadPolicy(){
  api('GET','/api/policy').then(function(s){
    document.getElementById('p-ip-rows').innerHTML=Object.keys(s.ips||{}).map(function(v){
      return policyEntryRow('ip',v,s.ips[v]);}).join('')||
      '<tr><td colspan="4" style="color:var(--muted)">没有 IP 策略。</td></tr>';
    document.getElementById('p-dev-rows').innerHTML=Object.keys(s.devices||{}).map(function(v){
      return policyEntryRow('device',v,s.devices[v]);}).join('')||
      '<tr><td colspan="4" style="color:var(--muted)">没有设备策略。</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

document.getElementById('p-add').onclick=function(){
  var kind=document.getElementById('p-kind').value;
  var value=document.getElementById('p-value').value.trim();
  var flag=document.getElementById('p-flag').value;
  if(!value){toast('值不能为空',false);return;}
  var body={kind:kind,value:value,action:'set'};
  body[flag]=true;
  body.note=document.getElementById('p-note').value.trim();
  api('POST','/api/policy',body).then(function(){
    toast(flag==='blocked'?'已拉黑（网关即时生效）':'已加入优先队列',true);
    document.getElementById('p-value').value='';
    loadPolicy();
  }).catch(function(e){toast(e.message,false);});
};

document.getElementById('pane-policy').onclick=function(ev){
  var b=ev.target.closest('button');if(!b){return;}
  api('POST','/api/policy',{kind:b.dataset.pk,value:b.dataset.pv,action:'remove'})
    .then(function(){toast('已移除',true);loadPolicy();})
    .catch(function(e){toast(e.message,false);});
};



// ---- 请求明细 ----

function renderRequestCards(){
  api('GET','/api/logs/summary?minutes=60').then(function(s){
    function card(label,value,note){
      return '<div class="card"><span>'+esc(label)+'</span><b>'+esc(String(value))+'</b>'
        +(note?'<div class="hint">'+esc(note)+'</div>':'')+'</div>';
    }
    var fail=(s.fail_rate*100).toFixed(1)+'%';
    document.getElementById('r-cards').innerHTML=
      card('RPM', s.rpm, '近 60 秒；5 分钟均值 '+s.rpm_5m)
      +card('TPM', s.tpm, '近 60 秒；5 分钟均值 '+s.tpm_5m)
      +card('失败率', fail, s.failed+' / '+s.requests+' 条')
      +card('窗口扣点', s.cost, s.window_minutes+' 分钟内');
  }).catch(function(){});
}

function loadRequests(){
  renderRequestCards();
  var q=new URLSearchParams();
  var t=document.getElementById('r-token').value.trim();
  var u=document.getElementById('r-user').value.trim();
  var m=document.getElementById('r-model').value.trim();
  if(t){q.set('token',t);}
  if(u){q.set('ident_user',u);}
  if(m){q.set('model',m);}
  var rid=document.getElementById('r-rid').value.trim();
  if(rid){q.set('req_id',rid);}
  q.set('limit',document.getElementById('r-limit').value);
  api('GET','/api/requests?'+q.toString()).then(function(s){
    var srcSel=document.getElementById('r-source').value;
    var rows=s.entries.filter(function(e){
      var isApp=!!(e.ident_user||e.ident_dev||e.ident_did);
      return !srcSel||(srcSel==='app'?isApp:!isApp);
    }).map(function(e){
      var when=new Date(e.ts*1000).toLocaleString();
      var mark=e.ok?'<span class="tag t-ok">✓</span>':'<span class="tag t-bad">✗</span>';
      var stream=e.stream?'<span class="tag t-off">流</span>':'';
      var reason=e.reason?'<div class="err">'+esc(e.reason)+'</div>':'';
      var smBits=[];
      if(e.ident_user){smBits.push(esc(e.ident_user));}
      if(e.ident_dev){smBits.push(esc(e.ident_dev));}
      if(e.ident_ver){smBits.push('v'+esc(e.ident_ver));}
      if(e.ident_did){smBits.push('<span class="mono">'+esc(e.ident_did)+'</span>');}
      if(e.ident_src){
        var src=String(e.ident_src);
        smBits.push(src.indexOf('bad:')===0
          ?'<span class="tag t-bad">'+esc(src)+'</span>'
          :'<span class="tag t-off">'+esc(src==='header'?'头':'body')+'</span>');
      }
      var smText=smBits.length?smBits.join(' '):'<span style="color:var(--muted)">-</span>';
      var srcTag=(e.ident_user||e.ident_dev||e.ident_did)
        ?'<span class="tag t-app">App</span>'
        :'<span class="tag t-api">直连</span>';
      return '<tr><td class="mono">'+esc(when)+'</td>'+
        '<td>'+mark+stream+'</td>'+
        '<td>'+srcTag+'</td>'+
        '<td>'+esc(e.token)+'</td>'+'<td>'+esc(e.user||'-')+'</td>'+
        '<td>'+smText+'</td>'+
        '<td>'+esc(e.model||'-')+'</td>'+
        '<td>'+esc(e.channel||'-')+'</td>'+
        '<td class="mono">'+(e.tokens_in||0)+'&rarr;'+(e.tokens_out||0)+'</td>'+
        '<td class="mono">'+(e.latency_ms||0)+'ms</td>'+
        '<td class="mono">'+esc(e.ip||'-')+'</td><td>'+reason+'</td></tr>';
    }).join('');
    document.getElementById('r-rows').innerHTML=rows||
      '<tr><td colspan="12" style="color:var(--muted)">没有匹配的请求记录。</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
document.getElementById('r-load').onclick=loadRequests;
document.getElementById('r-export').onclick=function(){
  var q=new URLSearchParams();
  var t=document.getElementById('r-token').value.trim();
  var m=document.getElementById('r-model').value.trim();
  if(t){q.set('token',t);}
  if(m){q.set('model',m);}          /* 后端按 token 过滤，model 只用于提示 */
  q.set('limit',document.getElementById('r-limit').value);
  q.set('format','csv');
  location.href='/api/requests?'+q.toString();
};

// ---- 用量 ----

function usageRow(name,slot){
  return '<tr><td>'+esc(name)+'</td><td class="mono">'+slot.requests+'（败 '+slot.failed+'）</td>'+
    '<td class="mono">'+slot.tokens_in+'&rarr;'+slot.tokens_out+'</td></tr>';
}

function fillUsageTable(id, buckets){
  var keys=Object.keys(buckets).sort(function(a,b){
    return buckets[b].requests-buckets[a].requests;});
  document.getElementById(id).innerHTML=keys.map(function(k){
    return usageRow(k,buckets[k]);}).join('')||
    '<tr><td style="color:var(--muted)">（无数据）</td></tr>';
}

function loadUsage(){
  var days=document.getElementById('u-days').value;
  api('GET','/api/usage'+(days?('?days='+days):'')).then(function(s){
    var w=s.requests.window;
    document.getElementById('u-cards').innerHTML=
      card('请求',w.requests)+card('成功',w.ok)+card('失败',w.failed)+
      card('tokens 输入',w.tokens_in)+card('tokens 输出',w.tokens_out)+
      card('平均耗时',w.avg_latency_ms+'ms')+
      card('收入(点)',w.revenue||0)+card('上游成本(点)',w.upstream_cost||0)+
      card('利润(点)',w.profit||0);
    fillUsageTable('u-token',s.requests.by_token);
    fillUsageTable('u-model',s.requests.by_model);
    fillUsageTable('u-channel',s.requests.by_channel);
    // 按分组：从令牌的组标签现场聚合（组是令牌属性，用量跟着令牌走）
    var byGroup={};
    (s.tokens||[]).forEach(function(t){
      var g=t.group||'default';
      var b=byGroup[g]||(byGroup[g]={requests:0,failed:0,tokens_in:0,tokens_out:0});
      b.requests+=t.usage.requests;b.failed+=t.usage.failed;
      b.tokens_in+=t.usage.tokens_in;b.tokens_out+=t.usage.tokens_out;
    });
    fillUsageTable('u-group',byGroup);
    document.getElementById('u-day').innerHTML=
      Object.keys(s.requests.by_day).sort().reverse().map(function(d){
        return usageRow(d,s.requests.by_day[d]);}).join('')||
      '<tr><td style="color:var(--muted)">（无数据）</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
document.getElementById('u-load').onclick=loadUsage;

// ---- 审计 ----

// ---- 插件日志 ----

function loadPlugins(){
  api('GET','/api/plugins').then(function(s){
    var rows=(s.plugins||[]).map(function(p){
      var seen=p.first_seen?new Date(p.first_seen*1000).toLocaleString():'—';
      var last=p.last_activity?new Date(p.last_activity*1000).toLocaleString():'—';
      return '<tr><td><a href="#" data-plugin="'+esc(p.plugin_id)+'" class="pl-open mono">'+
        esc(p.plugin_id)+'</a></td><td>'+p.files+'</td><td>'+p.bytes+'</td>'+
        '<td class="mono">'+esc(seen)+'</td><td class="mono">'+esc(last)+'</td></tr>';
    }).join('');
    document.getElementById('pl-rows').innerHTML=rows||
      '<tr><td colspan="5" style="color:var(--muted)">（还没有任何插件日志：插件带着 '+
      'X-DSH-Plugin-Id 头调用过一次之后就会出现）</td></tr>';
    document.getElementById('pl-detail').innerHTML='';
    document.getElementById('pl-root').textContent=s.root?('日志根：'+s.root):'';
    document.querySelectorAll('.pl-open').forEach(function(a){
      a.onclick=function(ev){ev.preventDefault();loadPluginDetail(a.dataset.plugin);};
    });
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
document.getElementById('pl-load').onclick=loadPlugins;

function loadPluginDetail(plugin){
  api('GET','/api/plugins?plugin='+encodeURIComponent(plugin)).then(function(s){
    var w=s.summary.window||{};
    var head='<h3 class="mono">'+esc(plugin)+'</h3>'+
      '<div class="cards">'+
      tcard('调用','ok '+w.ok+' / failed '+w.failed)+
      tcard('Tokens','in '+w.tokens_in+' / out '+w.tokens_out)+
      tcard('平均延迟',(w.avg_latency_ms||0)+' ms')+
      '</div>';
    var models=Object.keys(s.summary.by_model||{}).map(function(m){
      var b=s.summary.by_model[m];
      return '<tr><td class="mono">'+esc(m)+'</td><td>'+b.requests+'</td><td>'+b.ok+'</td>'+
        '<td>'+b.failed+'</td><td>'+b.tokens_in+'</td><td>'+b.tokens_out+'</td></tr>';
    }).join('')||'<tr><td colspan="6" style="color:var(--muted)">（无）</td></tr>';
    var events=(s.events||[]).map(function(e){
      return '<tr><td class="mono">'+esc(new Date(e.ts*1000).toLocaleString())+'</td>'+
        '<td><span class="tag t-on">'+esc(e.event)+'</span></td><td>'+
        esc(Object.keys(e).filter(function(k){return k!=='ts'&&k!=='schema'&&k!=='event';})
          .map(function(k){return k+'='+e[k];}).join('　'))+'</td></tr>';
    }).join('')||'<tr><td colspan="3" style="color:var(--muted)">（无接入事件）</td></tr>';
    var entries=(s.entries||[]).slice().reverse().map(function(e){
      return '<tr><td class="mono">'+esc(new Date(e.ts*1000).toLocaleString())+'</td>'+
        '<td>'+esc(e.model||'-')+'</td><td>'+esc(e.dialect||'-')+'</td>'+
        '<td>'+(e.ok?'<span class="tag t-on">ok</span>':'<span class="tag t-off">err</span>')+'</td>'+
        '<td>'+esc(e.status)+'</td><td>'+e.tokens_in+' / '+e.tokens_out+'</td>'+
        '<td>'+esc(e.latency_ms)+' ms</td><td>'+esc(e.reason||'')+'</td></tr>';
    }).join('')||'<tr><td colspan="8" style="color:var(--muted)">（无调用记录）</td></tr>';
    document.getElementById('pl-detail').innerHTML=head+
      '<section class="panel"><h2>接入事件</h2><table><thead><tr>'+
      '<th>时间</th><th>事件</th><th>详情</th></tr></thead><tbody>'+events+'</tbody></table></section>'+
      '<section class="panel"><h2>按模型</h2><table><thead><tr><th>模型</th><th>请求</th>'+
      '<th>ok</th><th>failed</th><th>in</th><th>out</th></tr></thead><tbody>'+models+
      '</tbody></table></section>'+
      '<section class="panel"><h2>最近调用（流水只记元数据，不含对话内容）</h2>'+
      '<div style="overflow-x:auto"><table><thead><tr><th>时间</th><th>模型</th><th>协议</th>'+
      '<th>结果</th><th>状态</th><th>tokens in/out</th><th>延迟</th><th>原因</th></tr></thead>'+
      '<tbody>'+entries+'</tbody></table></div></section>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}

function tcard(label,value){
  return '<div class="card"><span>'+esc(label)+'</span><b>'+esc(value)+'</b></div>';
}

// ---- 动态口令（TOIP） ----

function loadToip(){
  api('GET','/api/toip').then(function(s){
    var box=document.getElementById('tp-state');
    if(!s.enabled){
      box.innerHTML='<p class="hint">本站还没启用 TOIP。在网关机器上执行：'+
        '<code>hubrelay toip station</code> 创建站点身份，再 '+
        '<code>hubrelay toip ticket --name &lt;设备&gt; --plugins dsh-relayhub-bridge</code> '+
        '签一枚通行证。</p>';
    }else{
      var st=s.station;
      box.innerHTML='<div class="cards">'+
        tcard('站点',st.name)+
        tcard('当前动态口令',st.current_code+'（'+st.seconds_left+'s）')+
        tcard('站点 id',st.station_id)+
        '</div><p class="hint">口令 30 秒滚动一次，容错 ±1 窗口。'+
        '口令种子不下发到浏览器——它只存在网关磁盘上的 toip.json 里；'+
        '签发/吊销通行证请用 CLI。'+
        (st.base_url?(' 对外地址：<code>'+esc(st.base_url)+'</code>'):'')+'</p>';
    }
    var rows=(s.tickets||[]).map(function(t){
      var when=t.last_used?new Date(t.last_used*1000).toLocaleString():'从未';
      var exp=t.expires_at?new Date(t.expires_at*1000).toLocaleString():'不过期';
      return '<tr><td>'+esc(t.name)+'</td><td class="mono">'+esc(t.hint)+'</td>'+
        '<td class="mono">'+esc((t.plugins||[]).join(', ')||'*')+'</td>'+
        '<td>'+(t.enabled?'<span class="tag t-on">启用</span>':'<span class="tag t-off">停用</span>')+'</td>'+
        '<td>'+t.used_count+'</td><td class="mono">'+esc(when)+'</td>'+
        '<td class="mono">'+esc(t.last_ip||'—')+'</td><td class="mono">'+esc(exp)+'</td>'+
        '<td>'+(t.bound_token?'<span class="tag t-on">已绑定会话</span>':'—')+'</td></tr>';
    }).join('');
    document.getElementById('tp-rows').innerHTML=rows||
      '<tr><td colspan="9" style="color:var(--muted)">（还没有通行证）</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
function loadToipQr(){
  var box=document.getElementById('tp-qr');
  box.innerHTML='<p class="hint">生成中…</p>';
  api('GET','/api/toip/otpauth').then(function(s){
    if(!s.enabled){box.innerHTML='<p class="hint">尚未创建 TOIP 站点：先执行 <code>hubrelay toip station</code>。</p>';return;}
    if(s.png){
      box.innerHTML='<div class="card" style="display:inline-block;text-align:center">'+
        '<img alt="otpauth 二维码" src="'+s.png+'" width="200" height="200">'+
        '<p class="hint">用验证器 App 扫码添加；动态口令即「当前动态口令」卡片显示的 6 位数字。</p></div>';
    }else{
      box.innerHTML='<div class="card"><span>otpauth URI（服务端未装 qr 扩展：'+
        '<code>pip install "hubrelay[qr]"</code> 后可出图）</span><b class="mono" style="word-break:break-all">'+esc(s.otpauth)+'</b></div>'+
        '<p class="hint">把上面的 URI 贴进验证器 App 手动添加，效果与扫码一致。</p>';
    }
  }).catch(function(e){box.innerHTML='';toast('获取失败：'+e.message,false);});
}
document.getElementById('tp-load').onclick=loadToip;
document.getElementById('tp-qr-show').onclick=loadToipQr;

function themeModeToggle(){
  var m=document.getElementById('th-mode').value;
  document.getElementById('th-static-box').style.display=(m==='static')?'flex':'none';
  document.getElementById('th-rotate-box').style.display=(m==='rotate')?'flex':'none';
  document.getElementById('th-api-box').style.display=(m==='api')?'flex':'none';
}
function loadGuard(){
  api('GET','/api/guard').then(function(s){
    document.getElementById('gd-enabled').checked=!!s.enabled;
    document.getElementById('gd-action').value=s.action||'block';
    document.getElementById('gd-models').value=(s.models||[]).join(',');
    document.getElementById('gd-rules').value=(s.rules||[]).map(function(r){
      return r.pattern+(r.reason?(' => '+r.reason):'');
    }).join(NL);
    document.getElementById('gd-model-on').checked=!!s.model_enabled;
    document.getElementById('gd-endpoint').value=s.model_endpoint||'';
    document.getElementById('gd-model').value=s.model_name||'';
    document.getElementById('gd-key').value='';
    document.getElementById('gd-key').placeholder=s.has_model_key?'已设置，留空不改':'留空 = 不修改';
    document.getElementById('gd-timeout').value=s.model_timeout||3;
    document.getElementById('gd-failopen').checked=s.model_fail_open!==false;
    document.getElementById('gd-msg').textContent=s.enabled?'当前已启用':'当前未启用';
  }).catch(function(e){toast('读取失败：'+e.message,false);});
}
document.getElementById('gd-load').onclick=loadGuard;
document.getElementById('gd-save').onclick=function(){
  var body={enabled:document.getElementById('gd-enabled').checked,
    action:document.getElementById('gd-action').value,
    models:(document.getElementById('gd-models').value||'').split(',').map(function(x){return x.trim();}).filter(Boolean),
    rules:(document.getElementById('gd-rules').value||'').split(NL).filter(function(x){return x.trim();}),
    model_enabled:document.getElementById('gd-model-on').checked,
    model_endpoint:document.getElementById('gd-endpoint').value.trim(),
    model_name:document.getElementById('gd-model').value.trim(),
    model_key:document.getElementById('gd-key').value,
    model_timeout:parseFloat(document.getElementById('gd-timeout').value)||3,
    model_fail_open:document.getElementById('gd-failopen').checked};
  api('POST','/api/guard',body).then(function(){
    document.getElementById('gd-msg').textContent='已保存';
    document.getElementById('gd-key').value='';
    toast('安全检测设置已保存',true);
  }).catch(function(e){
    document.getElementById('gd-msg').textContent='';
    toast('保存失败：'+e.message,false);
  });
};
function loadPeers(){
  api('GET','/api/peers').then(function(s){
    document.getElementById('pr-warn').textContent=s.warning||'';
    var rows=(s.peers||[]).map(function(p){
      var seen=p.last_seen?new Date(p.last_seen*1000).toLocaleString():'—';
      return '<tr><td class="mono">'+p.peer_id+'</td><td class="mono">'+(p.url||'—')+'</td>'
        +'<td>'+(p.enabled?'<span class="tag ok">启用</span>':'<span class="tag">停用</span>')+'</td>'
        +'<td class="mono">'+seen+'</td><td>'+p.note+'</td></tr>';
    }).join('');
    document.getElementById('pr-rows').innerHTML=rows||'<tr><td colspan="5" class="hint">（没有配对站点）</td></tr>';
  }).catch(function(e){toast('读取失败：'+e.message,false);});
}
function loadMail(){
  api('GET','/api/mail').then(function(s){
    document.getElementById('ml-enabled').checked=!!s.enabled;
    document.getElementById('ml-host').value=s.host||'';
    document.getElementById('ml-port').value=s.port||465;
    document.getElementById('ml-tls').value=s.tls||'ssl';
    document.getElementById('ml-user').value=s.user||'';
    document.getElementById('ml-from').value=s.sender||'';
    document.getElementById('ml-pass').value='';
    document.getElementById('ml-pass').placeholder=s.has_password?'已设置，留空不改':'留空 = 不修改';
    document.getElementById('ml-domains').value=(s.allowed_domains||[]).join(NL);
    document.getElementById('ml-msg').textContent=s.enabled?'当前已启用':'当前未启用';
  }).catch(function(e){toast('读取失败：'+e.message,false);});
}
document.getElementById('ml-load').onclick=loadMail;
document.getElementById('ml-save').onclick=function(){
  var body={enabled:document.getElementById('ml-enabled').checked,
            host:document.getElementById('ml-host').value.trim(),
            port:parseInt(document.getElementById('ml-port').value,10)||465,
            tls:document.getElementById('ml-tls').value,
            user:document.getElementById('ml-user').value.trim(),
            password:document.getElementById('ml-pass').value,
            sender:document.getElementById('ml-from').value.trim(),
            allowed_domains:(document.getElementById('ml-domains').value||'').split(NL)};
  api('POST','/api/mail',body).then(function(s){
    document.getElementById('ml-msg').textContent='已保存'+(s.enabled?'，邮件服务已启用':'');
    document.getElementById('ml-pass').value='';
    toast('邮件设置已保存',true);
  }).catch(function(e){document.getElementById('ml-msg').textContent='';toast('保存失败：'+e.message,false);});
};
document.getElementById('ml-test').onclick=function(){
  var to=document.getElementById('ml-test-to').value.trim();
  if(!to){alert('请填收件地址');return;}
  document.getElementById('ml-msg').textContent='发送中…';
  api('POST','/api/mail/test',{to:to}).then(function(){
    document.getElementById('ml-msg').textContent='测试信已发出，请查收（含垃圾箱）';
    toast('已发送',true);
  }).catch(function(e){
    document.getElementById('ml-msg').textContent='发送失败：'+e.message;
    toast('发送失败：'+e.message,false);
  });
};
function loadTheme(){
  api('GET','/api/webui').then(function(s){
    document.getElementById('th-color').value=s.bg_color||'';
    document.getElementById('th-image').value=s.bg_image||'';
    document.getElementById('th-image-mobile').value=s.bg_image_mobile||'';
    document.getElementById('th-mode').value=s.bg_mode||'static';
    document.getElementById('th-fit').value=s.bg_fit||'cover';
    document.getElementById('th-images').value=(s.bg_images||[]).join(NL);
    document.getElementById('th-seconds').value=s.bg_rotate_seconds||60;
    document.getElementById('th-api').value=s.bg_api_url||'';
    document.getElementById('th-api-http').checked=!!s.bg_api_allow_http;
    var op=(s.bg_opacity!=null?s.bg_opacity:1);
    document.getElementById('th-opacity').value=op;
    document.getElementById('th-opacity-val').textContent=Math.round(op*100)+'%';
    themeModeToggle();
  }).catch(function(e){toast('读取失败：'+e.message,false);});
}
document.getElementById('th-mode').onchange=themeModeToggle;
document.getElementById('th-opacity').oninput=function(){
  document.getElementById('th-opacity-val').textContent=Math.round(this.value*100)+'%';};
document.getElementById('th-load').onclick=loadTheme;
document.getElementById('th-save').onclick=function(){
  var images=(document.getElementById('th-images').value||'').split(NL).map(function(x){return x.trim();}).filter(function(x){return x;});
  var body={bg_color:document.getElementById('th-color').value.trim(),
            bg_image:document.getElementById('th-image').value.trim(),
            bg_image_mobile:document.getElementById('th-image-mobile').value.trim(),
            bg_opacity:parseFloat(document.getElementById('th-opacity').value),
            bg_mode:document.getElementById('th-mode').value,
            bg_fit:document.getElementById('th-fit').value,
            bg_images:images,
            bg_rotate_seconds:parseInt(document.getElementById('th-seconds').value,10)||60,
            bg_api_url:document.getElementById('th-api').value.trim(),
            bg_api_allow_http:document.getElementById('th-api-http').checked};
  api('POST','/api/webui',body).then(function(s){
    document.getElementById('th-msg').textContent='已保存，刷新 /panel 即可看到新背景。';
    toast('外观已保存',true);
  }).catch(function(e){document.getElementById('th-msg').textContent='';toast('保存失败：'+e.message,false);});
};

function loadAudit(){
  var limit=document.getElementById('al-limit').value;
  api('GET','/api/audit?limit='+limit).then(function(s){
    var rows=s.entries.map(function(e){
      var when=new Date(e.ts*1000).toLocaleString();
      var detail=Object.keys(e).filter(function(k){return k!=='ts'&&k!=='event';})
        .map(function(k){return k+'='+esc(e[k]);}).join('　');
      return '<tr><td class="mono">'+esc(when)+'</td>'+
        '<td><span class="tag t-off">'+esc(e.event)+'</span></td><td>'+detail+'</td></tr>';
    }).join('');
    document.getElementById('al-rows').innerHTML=rows||
      '<tr><td colspan="3" style="color:var(--muted)">（还没有审计记录）</td></tr>';
  }).catch(function(e){toast('加载失败：'+e.message,false);});
}
document.getElementById('al-export').onclick=function(){
  window.open('/api/audit/export','_blank');
};
document.getElementById('al-load').onclick=loadAudit;

// ---- 自动刷新只作用于当前标签页 ----

function refreshActive(){
  var active=document.querySelector('#tabs button.active');
  if(active){loadPane(active.dataset.tab);}
}
setInterval(function(){
  if(document.getElementById('auto').checked&&!document.hidden){refreshActive();}
},4000);

// ================================================================ 模型广场

var MD_STATE=[],MD_LOADED=false;

function mdBrand(name){
  // g = 家族几何标记（用符号而非商标图形，规避版权）
  var brands=[[/claude|anthropic/i,'#c2410c','C','✳'],[/gpt|openai|o[134]/i,'#0f766e','G','⬡'],
    [/gemini|google/i,'#1d4ed8','\u2726'],[/deepseek/i,'#1e40af','D','≋'],
    [/glm|zhipu|\u667a\u8c31/i,'#4338ca','Z'],[/qwen|\u901a\u4e49|ali/i,'#7c3aed','Q'],
    [/kimi|moonshot/i,'#0f172a','K','◑'],[/grok|xai/i,'#111827','X','✕'],[/doubao|\u8c46\u5305/i,'#0369a1','V']];
  for(var i=0;i<brands.length;i++){
    if(brands[i][0].test(name)) return {c:brands[i][1],l:brands[i][2],g:brands[i][3]}; }
  var ch=(String(name||'?').trim()[0]||'?').toUpperCase();
  return {c:'#475569', l:ch, g:ch};
}

function mdMedian(nums){
  if(!nums.length) return 0;
  var a=nums.slice().sort(function(x,y){return x-y;});
  var m=Math.floor(a.length/2);
  return a.length%2?a[m]:(a[m-1]+a[m])/2;
}

function mdFmt(n){
  n=Number(n||0);
  if(n>=1e6) return (n/1e6).toFixed(1)+'M';
  if(n>=1e3) return (n/1e3).toFixed(1)+'k';
  return String(Math.round(n));
}

function mdPrice(n){
  n=Number(n||0);
  if(!isFinite(n)) return '0';
  return String(parseFloat(n.toFixed(6)));
}

async function loadModels(){
  var msg=document.getElementById('md-msg');
  msg.textContent='读取中…';
  try{
    var st=await api('GET','/api/state');
    var rq={entries:[]};
    try{ rq=await api('GET','/api/requests?limit=2000'); }catch(e){}
    var map={};
    function rec(name){
      if(!map[name]) map[name]={name:name,channels:{},groups:{},protocols:{},
        pin:Infinity,pout:Infinity,cache:false,peak:false,longctx:false,on:true,
        calls:0,ok:0,tin:0,tout:0,speeds:[]};
      return map[name];
    }
    (st.keys||[]).forEach(function(k){
      (k.models||[]).forEach(function(m){
        var r=rec(m);
        if(!r.icon && k.icon) r.icon=k.icon;
        r.channels[k.label||k.key_id||'']=1;
        if(k.group) r.groups[k.group]=1;
        if(k.protocol) r.protocols[k.protocol]=1;
        var pin=Number(k.price_in_per_1k||0), pout=Number(k.price_out_per_1k||0);
        if(pin>0){ r.pin=Math.min(r.pin,pin); r.cache=true; }
        if(pout>0) r.pout=Math.min(r.pout,pout);
        if((k.peak_hours||[]).length) r.peak=true;
        if(k.long_context_threshold>0) r.longctx=true;
        if(k.enabled===false) r.on=false;
      });
    });
    var pricing=(st.pricing||{});
    var pm=pricing.models||{};
    Object.keys(map).forEach(function(m){
      var q=pm[m];
      if(!q) return;
      if(Number(q.price_in_per_1m)>0) map[m].pin=Number(q.price_in_per_1m)/1000;
      if(Number(q.price_out_per_1m)>0) map[m].pout=Number(q.price_out_per_1m)/1000;
      if(Number(q.price_in_per_1m)>0||Number(q.price_out_per_1m)>0) map[m].cache=true;
      if(q.has_time_rule) map[m].peak=true;
      if(q.unit) map[m].unit=q.unit;
      if(q.long_ctx) map[m].longctx=true;
      if(q.intro) map[m].intro=q.intro;
      map[m].quote=q;
    });
    (rq.entries||[]).forEach(function(e){
      // 只给渠道里真实存在的模型累计调用统计；用户请求过的不存在模型
      // （拼错名/已下线/探测）不能凭请求日志创出卡片混进模型广场。
      if(!e.model||!map[e.model]) return;
      var r=map[e.model];
      r.calls++; if(e.ok) r.ok++;
      r.tin+=Number(e.tokens_in||0); r.tout+=Number(e.tokens_out||0);
      var ms=Number(e.latency_ms||0), out=Number(e.tokens_out||0);
      if(e.ok && ms>200 && out>0) r.speeds.push(out/(ms/1000));
    });
    MD_STATE=Object.keys(map).map(function(k){return map[k];});
    MD_LOADED=true;
    renderModels();
    msg.textContent=MD_STATE.length+' 个模型 · '+((rq.entries||[]).length)+' 条请求';
  }catch(e){ msg.textContent='读取失败：'+e.message; }
}

function renderModels(){
  var box=document.getElementById('md-grid');
  var q=(document.getElementById('md-q').value||'').trim().toLowerCase();
  var sortKey=document.getElementById('md-sort').value;
  var list=MD_STATE.filter(function(m){
    if(!q) return true;
    var hay=[m.name,m.intro||''].concat(Object.keys(m.channels),Object.keys(m.groups)).join(' ').toLowerCase();
    return hay.indexOf(q)>=0;
  });
  function speedOf(m){return mdMedian(m.speeds);}
  function okOf(m){return m.calls?m.ok/m.calls:0;}
  function priceOf(m){return (m.pin===Infinity?0:m.pin*1000)+(m.pout===Infinity?0:m.pout*1000);}
  list.sort(function(a,b){
    if(sortKey==='ok') return okOf(b)-okOf(a)||b.calls-a.calls;
    if(sortKey==='speed') return speedOf(b)-speedOf(a);
    if(sortKey==='price') return priceOf(a)-priceOf(b);
    if(sortKey==='name') return a.name.localeCompare(b.name);
    return b.calls-a.calls;
  });
  if(!list.length){ box.innerHTML='<p class="muted">没有匹配的模型</p>'; return; }
  box.innerHTML=list.map(function(m){
    var b=mdBrand(m.name);
    var chips=[];
    Object.keys(m.protocols).forEach(function(p){
      chips.push('<span class="chip2">'+esc(p.replace('-messages','').replace('-chat','').replace('-api',''))+'</span>');});
    Object.keys(m.groups).forEach(function(g){
      if(g!=='default') chips.push('<span class="chip2">'+esc(g)+'</span>'); });
    if(m.peak) chips.push('<span class="chip2">分时</span>');
    if(m.longctx) chips.push('<span class="chip2">长上下文</span>');
    if(m.unit) chips.push('<span class="chip2">'+esc({page:'按页','1k_chars':'按字符',hour:'按小时',second:'按秒'}[m.unit]||m.unit)+'</span>');
    var speed=speedOf(m);
    var rate=m.calls?(okOf(m)*100).toFixed(1)+'%':'—';
    var hasPrice=!(m.pin===Infinity&&m.pout===Infinity);
    var uq=m.quote&&m.quote.unit;
    var priceHtml='';
    if(uq){
      var ul={page:['按页','元/页'],'1k_chars':['按字符','元/千字符'],hour:['按小时','元/小时'],second:['按秒','元/秒']}[uq]||['按单位','元/单位'];
      priceHtml='<div class="mprice"><div><span class="k">'+ul[0]+'</span><span class="v">'+mdPrice(m.quote.unit_price)+'</span><span class="u">'+ul[1]+' · 不分时</span></div></div>';
    }else if(hasPrice){
      priceHtml='<div class="mprice">'
        +'<div><span class="k">入</span><span class="v">'+(m.pin===Infinity?'0':mdPrice(m.pin*1000))+'</span><span class="u">元/百万</span></div>'
        +'<div><span class="k">出</span><span class="v">'+(m.pout===Infinity?'0':mdPrice(m.pout*1000))+'</span><span class="u">元/百万</span></div>'
        +(m.quote&&m.quote.price_cache_per_1m!==undefined&&m.quote.price_cache_per_1m!==null
          ?'<div><span class="k">缓存</span><span class="v">'+mdPrice(m.quote.price_cache_per_1m)+'</span><span class="u">元/百万</span></div>'
          :'')
        +(m.quote&&m.quote.long_ctx
          ?'<div><span class="k">长上下文&gt;'+Math.round(m.quote.long_ctx.threshold/1000)+'K</span><span class="v">'+mdPrice(m.quote.long_ctx.price_in_per_1m)+' / '+mdPrice(m.quote.long_ctx.price_out_per_1m)+'</span><span class="u">元/百万</span></div>'
          :'')
        +'</div>'
        +(m.quote?'<div class="msub">'+esc((m.quote.group_multiplier!==1||m.quote.has_time_rule)
          ? ('分组 ×'+m.quote.group_multiplier+(m.quote.has_time_rule?' · 分时 ×'+m.quote.time_multiplier:''))
          : '')+'</div>':'');
    }else{
      priceHtml='<div class="mprice"><span class="u">未配置价格</span></div>';
    }
    var dot=m.on?'#2e9e6b':'#c3c8d0';
    var ic=m.icon
      ? '<img class="micon img" src="'+esc(m.icon)+'" alt="" loading="lazy">'
      : '<div class="micon" style="background:'+b.c+'">'+b.g+'</div>';
    return '<div class="mcard"><div class="mbody">'
      +'<div class="mhead">'
      + ic
      +'<div style="min-width:0;flex:1">'
      +'<div class="mname" title="'+esc(m.name)+'">'+esc(m.name)+'</div>'
      +'<div class="msub">'+esc(Object.keys(m.channels).slice(0,2).join(' / ')||'未绑定渠道')+'</div>'
      +'</div>'
      +'<div class="mdot" style="background:'+dot+'" title="'+(m.on?'运行中':'已停用')+'"></div>'
      +'</div>'
      +(m.intro?'<div class="mint">'+esc(m.intro)+'</div>':'')
      +(chips.length?'<div class="mchips">'+chips.join('')+'</div>':'')
      +priceHtml
      +(m.calls
        ? '<div class="mstats">'
          +'<div><b>'+speed.toFixed(1)+'</b><span>tok/s</span></div>'
          +'<div><b>'+rate+'</b><span>成功率</span></div>'
          +'<div><b>'+mdFmt(m.calls)+'</b><span>调用</span></div>'
          +'</div>'
        : '<div class="mstats empty">暂无调用数据</div>')
      +'</div></div>';
  }).join('');
}

document.getElementById('md-refresh').onclick=loadModels;
document.getElementById('md-q').oninput=renderModels;
document.getElementById('md-sort').onchange=renderModels;

// ================================================================ 按权限隐藏页签
// 客户端隐藏只是体验层，服务端照样按 scope 拦——但让没权限的人看见点不动的按钮同样糟糕。
var TAB_SCOPES={
  pool:'channel:read', tokens:'token:read', users:'user:read',
  policy:'config:read', theme:'config:write', server:'config:read',
  audit:'logs:read', plugins:'config:read', toip:'config:read',
  newapi:'config:read', requests:'logs:read', usage:'usage:read',
  clients:'logs:read', models:null
};

async function gateTabs(){
  try{
    var st=await api('GET','/api/state');
    var scopes=st.scopes||[];
    document.querySelectorAll('#tabs button').forEach(function(b){
      var need=TAB_SCOPES[b.dataset.tab];
      if(need && scopes.indexOf(need)<0){ b.style.display='none'; }
    });
    var active=document.querySelector('#tabs button.active');
    if(!active||active.style.display==='none'){
      var first=Array.prototype.filter.call(
        document.querySelectorAll('#tabs button'),
        function(b){return b.style.display!=='none';})[0];
      if(first) switchTab(first.dataset.tab);
    }
  }catch(e){}
}
gateTabs();

// 深链接：#models 直接打开对应页签（截图/分享都对得上）
(function(){
  var h=(location.hash||'').replace('#','');
  if(h && document.querySelector('#tabs button[data-tab="'+h+'"]')) switchTab(h);
  else switchTab('pool');
})();
</script>

<script>
/* 客户端 EN/中文切换：文本节点 + 属性 + 动态 DOM（MutationObserver）+ 原生弹窗。
   语言存 localStorage('rh_lang')，也支持 ?lang=en|zh 直接指定。
   DICT：中文(空白归一) -> 英文；PHRASES 长键优先短语替换处理拼接文案。 */
(function(){
  var DICT = {
    "接入": "Access",
    "用户与计费": "Users & Billing",
    "系统": "System",
    "站点设置": "Site Settings",
    "其他": "Other",
    "中转站控制台": "Relay Station Console",
    "自动刷新": "Auto refresh",
    "刷新": "Refresh",
    "客户端": "Clients",
    "渠道": "Channels",
    "下游令牌": "Tokens",
    "接入策略": "Access Policy",
    "用户": "Users",
    "请求": "Requests",
    "用量": "Usage",
    "审计": "Audit",
    "外部用户库": "External Directory",
    "外部源": "External Source",
    "影子账号": "Shadow Accounts",
    "模式": "Mode",
    "端点": "Endpoint",
    "缓存": "Cache",
    "超时": "Timeout",
    "权威源": "Authoritative Source",
    "测试": "Test",
    "同步": "Sync",
    "连通性测试": "Connectivity Test",
    "接入客户端": "Connected Clients",
    "添加渠道": "Add Channel",
    "添加用户": "Add User",
    "调度与熔断": "Scheduling & Circuit Breaker",
    "调度策略": "Scheduling Policy",
    "模型": "Model",
    "模型映射": "Model Mapping",
    "模型限制": "Model Whitelist",
    "协议": "Protocol",
    "上游协议": "Upstream Protocol",
    "上游 Key": "Upstream Key",
    "名称": "Name",
    "备注": "Note",
    "状态": "Status",
    "版本": "Version",
    "启用": "Enabled",
    "禁用": "Disable",
    "移除": "Remove",
    "编辑": "Edit",
    "删除": "Delete",
    "保存": "Save",
    "取消编辑": "Cancel",
    "创建": "Create",
    "生成": "Generate",
    "生成数量": "Count",
    "优先级": "Priority",
    "权重": "Weight",
    "分组": "Group",
    "分组倍率": "Group Multiplier",
    "作用域": "Scope",
    "限额": "Quota",
    "日配额": "Daily Quota",
    "有效期(天)": "Expires (days)",
    "发放": "Issue",
    "发放下游令牌": "Issue Token",
    "吊销": "Revoke",
    "兑换码": "Redeem Codes",
    "面额": "Face Value",
    "每张面额": "Per-code Value",
    "初始额度": "Initial Credit",
    "发额度": "Grant Credit",
    "注册送额度": "Signup Bonus",
    "开放注册": "Open Registration",
    "计费规则": "Billing Rules",
    "保存规则": "Save Rules",
    "输入 价/1k tokens": "Input ¥/1k tok",
    "输出 价/1k tokens": "Output ¥/1k tok",
    "分组筛选：": "Group filter:",
    "全部": "All",
    "全部分组": "All groups",
    "全部模型": "All models",
    "不限": "Unlimited",
    "不限制": "Unlimited",
    "可用": "Available",
    "密码": "Password",
    "用户名": "Username",
    "管理员": "Admin",
    "设备": "Device",
    "设备 ID": "Device ID",
    "设备名": "Device Name",
    "设备策略": "Device Policy",
    "设备（ID / 令牌名）": "Device (ID / Token name)",
    "设备策略": "Device Policies",
    "没有设备策略。": "No device policies.",
    "没有 IP 策略。": "No IP policies.",
    "拉黑": "Blacklist",
    "已拉黑": "Blacklisted",
    "已禁用": "Disabled",
    "已禁用(鉴权失效)": "Disabled (auth failed)",
    "优先队列": "Priority Queue",
    "接入策略（拉黑 / 优先队列）": "Access Policy (Blacklist / Priority Queue)",
    "复位熔断": "Reset Breaker",
    "连续失败阈值": "Failure Threshold",
    "窗口": "Window",
    "探活": "Health Probe",
    "来源": "Source",
    "客户端用户": "Client User",
    "客户端身份": "Client Identity",
    "无客户端身份": "No client identity",
    "直连 API": "Direct API",
    "直连 API，无客户端身份": "Direct API, no client identity",
    "用户 / 令牌": "User / Token",
    "最近来源（客户端身份）": "Recent Sources",
    "最近 IP": "Recent IPs",
    "最近活跃": "Last Active",
    "在线": "Online",
    "事件": "Event",
    "时间": "Time",
    "动作": "Action",
    "结果": "Result",
    "详情": "Detail",
    "耗时": "Latency",
    "条数": "Rows",
    "查询": "Query",
    "按日": "By day",
    "按模型": "By model",
    "按渠道": "By channel",
    "按令牌": "By token",
    "按分组": "By group",
    "请求明细": "Request Log",
    "用量统计": "Usage Stats",
    "操作审计": "Audit Log",
    "今日请求": "Requests Today",
    "令牌": "Token",
    "有效": "Valid",
    "类型": "Type",
    "额度/已用": "Credit/Used",
    "累计（失败）": "Total (failed)",
    "流": "Stream",
    "关闭": "Close",
    "值": "Value",
    "新令牌明文（只显示这一次）：": "New token plaintext (shown ONCE):",
    "还没有令牌，用上面的表单发放。": "No tokens yet — issue one with the form above.",
    "还没有渠道，用上面的表单加一个。": "No channels yet — add one with the form above.",
    "还没有用户。": "No users yet.",
    "还没有兑换码。": "No redeem codes yet.",
    "还没有任何请求流量。": "No request traffic yet.",
    "常用模型": "Common models",
    "应用": "App",
    "开放": "Open",
    "归因": "Attribution",
    "无动作": "None",
    "连续失败": "Consecutive failures",
    "模型窗口": "Model windows",
    "站点": "Site",
    "站点名称": "Site Name",
    "保存名称": "Save Name",
    "账单": "Billing",
    "new-api 账单": "new-api Billing",
    "站点地址": "Station URL",
    "开始": "Start",
    "结束": "End",
    "查询余额": "Check Balance",
    "单次请求成本": "Per-request Cost",
    "查单次成本": "Look up cost",
    "本站在线查询（billing 接口）": "This station's billing API",
    "本站在线查询（billing / pricing 接口）": "This station's billing and pricing API",
    "开放 billing 接口": "Enable billing API",
    "开放 /api/pricing 价目接口": "Enable /api/pricing price list",
    "（对标 new-api）；并可公开访问": "(new-api compatible); public access to",
    "查看本站模型价目（模型介绍、分组倍率、按页/按字符/长上下文计价）。默认关闭，改完即时生效、无需重启。": "Browse this station's model pricing (intros, group multipliers, per-page / per-character / long-context tiers). Off by default; takes effect on the next request.",
    "本站已启用的模型：对外售价（按当前分组与时段折算，元/百万 tokens）、速度（输出 tok/s 中位数）、成功率、调用量。 数据来自渠道清单、计费配置与请求明细，本地计算，不依赖第三方打点。": "Models enabled on this station: public prices (by current group and time window, per 1M tokens), speed (median output tok/s), success rate and calls. Computed locally from channels, billing config and request logs; no third-party tracking.",
    "项": "Item",
    "总额度": "Total Credit",
    "已用": "Used",
    "剩余": "Remaining",
    "插件": "Plugins",
    "动态口令": "TOTP",
    "外观": "Appearance",
    "消息": "Messages",
    "调用": "Calls",
    "失败": "Failed",
    "成功率": "Success rate",
    "服务器": "Server",
    "迁移": "Migrate",
    "服务器状态": "Server Status",
    "站点迁移": "Site Migration",
    "进程与机器概况。内存细节需要服务端装 psutil，没有则显示「不可用」而不是 0。": "Process and machine overview. Memory details need psutil on the server; without it we show \\\"unavailable\\\" rather than 0.",
    "导出迁移包": "Export bundle",
    "口令（含密钥时必填，≥8 位）": "Passphrase (required with secrets, ≥8 chars)",
    "包含上游 Key": "Include upstream keys",
    "预演导入": "Dry-run import",
    "确认导入": "Confirm import",
    "PID": "PID",
    "平台": "Platform",
    "运行时长": "Uptime",
    "线程数": "Threads",
    "负载(1m)": "Load (1m)",
    "进程内存": "Process memory",
    "系统内存": "System memory",
    "数据盘": "Data disk",
    "数据目录": "Data directory",
    "号池 Key": "Pool keys",
    "项": "Item",
    "不可用（Windows 无 getloadavg）": "unavailable (no getloadavg on Windows)",
    "不可用（未装 psutil）": "unavailable (psutil not installed)",
    "导出中…": "Exporting…",
    "预演中…": "Dry-running…",
    "导入中…": "Importing…",
    "先选一个迁移包": "Pick a bundle first",
    "不是合法 JSON": "Not valid JSON",
    "确认写入？同名用户与同哈希令牌会被跳过，现有账号不会被覆盖。": "Write now? Same-name users and same-hash tokens are skipped; existing accounts are never overwritten.",
    "导出用户、令牌（仅哈希）与站点设置。默认不含上游 Key；要带密钥必须填口令，导出的是加密块。导入默认只预演，确认后再写入。": "Exports users, token hashes and site settings. Upstream keys are excluded by default; including them requires a passphrase and yields an encrypted blob. Import dry-runs first.",
    "显示在用户面板、落地页与管理面的标题上；留空恢复默认 relay-hub。": "Shown as the title on the user panel, landing page and admin console; leave blank to restore the default relay-hub.",
    " · 控制台": " · Console",
    " 分": " m",
    " 分钟内": " min",
    " 条": " req",
    " 点": " pts",
    "/分": "/min",
    "/天": "/day",
    "0 = 未配价": "0 = no price set",
    "0=不限": "0 = unlimited",
    "0=永久": "0 = never expires",
    "1.0（免费填 0）": "1.0 (0 for free)",
    "1.2.3.4 或 设备ID/令牌名": "1.2.3.4 or device ID / token name",
    "3-32 字符": "3-32 characters",
    "9,10,..,21（空 = 不启用分时）": "9,10,..,21 (blank = time-of-day off)",
    "App 客户端": "App Client",
    "App 流量按「客户端身份+ 设备」聚合；没有身份头的按直连 API 令牌聚合。 在线 = 最近 2 分钟有请求。这里是所有接入方的总账，请求明细在「请求」页。": "App traffic is aggregated by client identity + device; requests without an identity header are aggregated by direct API token. Online = active within the last 2 minutes. This is the ledger for all connected clients; request details live in the Requests tab.",
    "App 设备": "App Devices",
    "Authorization（留空 = 不带）": "Authorization (blank = none)",
    "Base URL 不能为空": "Base URL is required",
    "GB 可用（已用": "GB free (used ",
    "ID 字段": "ID Field",
    "IP 策略": "IP Policies",
    "TOIP 动态口令接入": "TOIP TOTP Access",
    "VIP（队列优待）": "VIP (queue priority)",
    "X-DSH-Plugin-Id 头调用过一次之后就会出现）": " X-DSH-Plugin-Id header has been used once)",
    "__SITE__ · 控制台": "__SITE__ · Console",
    "contain（完整显示）": "contain (fit)",
    "cover（铺满裁切）": "cover (fill & crop)",
    "default（如 class-2 / vip）": "default (e.g. class-2 / vip)",
    "err 冷却秒": "err cooldown (s)",
    "glm-5.2:1000000, qwen3-32b （留空 = 对全部模型开放）": "glm-5.2:1000000, qwen3-32b (blank = all models)",
    "https://站点域名": "https://your-station-domain",
    "hubrelay toip revoke <名称>": "hubrelay toip revoke <name>",
    "hubrelay toip ticket --name &lt;设备&gt; --plugins dsh-relayhub-bridge": "hubrelay toip ticket --name <device> --plugins dsh-relayhub-bridge",
    "ms，回文：": "ms, reply: ",
    "normal（真实模型）": "normal (real models)",
    "ok（留空 = 2xx 即通过）": "ok (blank = any 2xx passes)",
    "otpauth URI（服务端未装 qr 扩展：": "otpauth URI (server lacks the qr extra: ",
    "plan 冷却秒": "plan cooldown (s)",
    "pluginlogs/<插件>/<日期>.jsonl": "pluginlogs/<plugin>/<date>.jsonl",
    "request_id 取自上游响应头": "request_id comes from the upstream response header",
    "requests.<日期>.jsonl": "requests.<date>.jsonl",
    "soft 冷却秒": "soft cooldown (s)",
    "sync（拉全量）": "sync (pull all)",
    "test·合成": "test·synthetic",
    "test（合成应答，公网性能测试）": "test (synthetic reply, public perf test)",
    "tokens 输入": "tokens in",
    "tokens 输出": "tokens out",
    "true（留空 = 按真值判断）": "true (blank = truthiness)",
    "user.quota（= 剩余额度）": "user.quota (= remaining credit)",
    "users（sync 模式用）": "users (for sync mode)",
    "validate（登录校验）": "validate (login check)",
    "· 控制台": "· Console",
    "· 无余额接口": "· no balance API",
    "。吊销通行证并可一并收回会话令牌：": ". Revoking a pass also revokes its session tokens:",
    "。清理用": ". Clean up with",
    "「": "'",
    "」": "'",
    "」失败：": "' failed: ",
    "」正常，": "' OK, ",
    "」？": "'?",
    "」？影子账号会保留（只是不再走它登录）": "'? Shadow accounts are kept (they can no longer log in via it)",
    "」？该设备会立刻 401。": "'? That device will immediately get 401.",
    "上游 Key 只写不读：页面永远只显示尾 4 位，明文不会回到浏览器。 优先级越大越优先（高优先级全灭才落到低优先级）；映射让客户端只用干净模型名。": "Upstream keys are write-only: the page only ever shows the last 4 characters, and plaintext never returns to the browser. Higher priority wins (lower priority is used only after higher ones are all down); mappings let clients use clean model names.",
    "上游成本(点)": "Upstream cost (pts)",
    "上游输入价/1k": "Upstream input /1k",
    "上游输出价/1k": "Upstream output /1k",
    "不做 SQL / 文件直连": "No direct SQL / file access",
    "不加密（不推荐）": "None (not recommended)",
    "不可用": "Unavailable",
    "不落盘、不进日志": "never stored or logged",
    "不过期": "Never expires",
    "与": "and",
    "严重": "Critical",
    "个。外部用户首次登录（validate）或点「同步」（sync） 之后会出现在「用户」页，并标注来源；它们的本地密码永远是空的（改密码请到原系统）。": ". External users appear on the Users tab after first login (validate) or clicking Sync (sync), marked with their source; their local password is always empty (change passwords in the source system).",
    "个模型 ·": " models ·",
    "个模型（勾选后点「应用选中」）": " models (tick then click Apply selected)",
    "为什么（可选）": "why (optional)",
    "为该用户设置新密码（至少 8 位）：": "Set a new password for this user (at least 8 chars): ",
    "仅记录": "Log only",
    "从接口拉取": "From API",
    "从未": "Never",
    "令牌已发放（明文只显示这一次）": "Token issued (plaintext shown only once)",
    "优先": "Priority",
    "会话": "Sessions",
    "余额": "Balance",
    "保存中…": "Saving…",
    "保存修改": "Save changes",
    "保存外观": "Save Appearance",
    "保存失败：": "Save failed: ",
    "保存源": "Save Source",
    "值不能为空": "Value is required",
    "停用": "Disable",
    "允许 http": "Allow http",
    "允许插件": "Allowed plugins",
    "允许注册的邮箱域名（一行一个，留空 = 不限；example.com 同时覆盖 a.example.com）": "Allowed email domains for signup (one per line, blank = any; example.com also covers a.example.com)",
    "允许直连（危险）": "Allow direct passthrough (dangerous)",
    "允许自查用量": "Allow usage self-check",
    "元/百万": "yuan/M",
    "先保存渠道，再拉取模型清单": "Save the channel first, then fetch models",
    "先勾选服务商": "Select a provider first",
    "先建一个源": "Create a source first",
    "入": "in",
    "全不选": "Select none",
    "全站公告": "Site Announcement",
    "全选": "Select all",
    "全部作用域": "All scopes",
    "全部渠道组": "All channel groups",
    "全部状态": "All states",
    "全部用户": "All users",
    "公司统一账号": "Corporate SSO account",
    "公告已保存": "Announcement saved",
    "公网面板外观": "Public Panel Appearance",
    "其中 App 流量": "of which App traffic",
    "冷却": "Cooling",
    "冷却[": "Cooling[",
    "出": "out",
    "出站头值": "Outbound header value",
    "出站头名": "Outbound header name",
    "分": "m",
    "分时": "Time-of-day",
    "分组=": "group=",
    "分组倍率：": "Group multiplier: ",
    "分组字段": "Group field",
    "分钟内": " min",
    "列表路径": "List path",
    "创建失败：": "Create failed: ",
    "创建站点身份，再": "Create the station identity, then",
    "删除外部源「": "Delete external source '",
    "删除渠道「": "Delete channel '",
    "删除该用户？其 API Key 不再计费（余额不退）。": "Delete this user? Their API keys stop billing (balance is not refunded).",
    "利润(点)": "Profit (pts)",
    "到期时间（留空 = 长期有效）": "Expires at (blank = never)",
    "加密": "Encryption",
    "加载失败：": "Load failed: ",
    "勾选服务商、填 Key（域名可覆盖预填值）；「测试选中」同时查模型端点与余额端点。 余额接口受账号/套餐限制，取不到只标错，不影响模型结果。": "Tick providers and enter keys (domain can override the preset); 'Test selected' checks both the models endpoint and the balance endpoint. Balance APIs may be restricted by plan; failures are only flagged and do not affect model results.",
    "单位": "Unit",
    "原因": "Reason",
    "发件地址": "From address",
    "发布 / 更新": "Publish / Update",
    "发放失败：": "Issue failed: ",
    "发放时填了分组的令牌可按组筛选/汇总，适合按批次/分组管理。": "Tokens issued with a group can be filtered and summarized by group — handy for batch management.",
    "发送中…": "Sending…",
    "发送失败：": "Send failed: ",
    "发送测试信": "Send test email",
    "取消": "Cancel",
    "口令 30 秒滚动一次，容错 ±1 窗口。": "Codes roll every 30 seconds with ±1 window tolerance.",
    "口令种子不下发到浏览器——它只存在网关磁盘上的 toip.json 里；": "The TOTP seed is never sent to the browser — it lives only in toip.json on the gateway disk;",
    "只对这些模型生效": "Applies only to these models",
    "只记元数据，不含对话内容。明细落在 RELAYHUB_HOME\\requests.jsonl。": "Metadata only, no conversation content. Logs live in RELAYHUB_HOME\\requests.jsonl.",
    "可用 · 连败": "Available · failures",
    "可留空（自建无鉴权）；编辑时留空表示不改动": "Can be blank (self-hosted, no auth); while editing, blank means unchanged",
    "吊销令牌「": "Revoke token '",
    "同步失败：": "Sync failed: ",
    "同步完成：新增": "Sync done: added",
    "后可出图）": ", renders the image)",
    "否": "No",
    "否（本站仍可注册）": "No (local signup stays open)",
    "启用=": "enabled=",
    "启用字段": "Enabled field",
    "启用轻量模型判定": "Enable lightweight model check",
    "启用邮件服务": "Enable mail service",
    "命中动作": "On match",
    "固定一张": "Single image",
    "在线（2 分钟内）": "Online (within 2 min)",
    "地址": "Address",
    "填充": "Fit",
    "壁纸接口 https 地址（返回图片 URL 或 JSON）": "Wallpaper API https URL (returns image URL or JSON)",
    "外观已保存": "Appearance saved",
    "外部库": "External",
    "外部用户库（只出站请求，不直连数据库）": "External Directory (outbound HTTP only, no direct DB access)",
    "多图轮换": "Rotating images",
    "失败×": "failed×",
    "失败率": "Failure rate",
    "失败：": "Failed: ",
    "头": "header",
    "头（或使用 TOIP 发放的会话令牌）时，这次调用会同时记进": " header (or a TOIP-issued session token), this call is also logged to",
    "字节": "Bytes",
    "安全检测设置已保存": "Safety check settings saved",
    "家…": " providers…",
    "密码/授权码": "Password / auth code",
    "密码已重置": "Password reset",
    "密码至少 8 位": "Password must be at least 8 characters",
    "密钥": "Key",
    "对外名=上游名, 如 glm-5.2=[满血]GLM-5.2 （留空 = 不映射）": "public=upstream, e.g. glm-5.2=[full]GLM-5.2 (blank = no mapping)",
    "对外地址：": "Public URL: ",
    "对方把自家账号系统包一层 HTTP API（JSON），本站按下面的字段映射去问它。": "The other side wraps its account system in an HTTP JSON API; this site queries it using the field mapping below.",
    "导出 CSV": "Export CSV",
    "导出 JSONL": "Export JSONL",
    "小时": "h",
    "尚未创建 TOIP 站点：先执行": "TOIP station not created yet: run",
    "峰时倍率": "Peak multiplier",
    "峰时小时": "Peak hours",
    "已保存": "Saved",
    "已保存修改（下一请求即生效）": "Changes saved (effective from the next request)",
    "已保存（下一请求生效）": "Saved (effective from the next request)",
    "已保存（网关下个请求即热加载）": "Saved (hot-reloaded on the next request)",
    "已保存，刷新 /panel 即可看到新背景。": "Saved — reload /panel to see the new background.",
    "已保存，网关会立刻生效": "Saved — takes effect immediately",
    "已停用": "Disabled",
    "已写入模型栏（还未保存，点「保存」才生效）": "Written to the models field (not saved yet — click Save to apply)",
    "已删除": "Deleted",
    "已加入优先队列": "Added to priority queue",
    "已发送": "Sent",
    "已复位熔断": "Circuit breaker reset",
    "已拉黑（网关即时生效）": "Blacklisted (effective immediately)",
    "已生成（只显示这一次）": "Generated (shown only once)",
    "已用（": "Used (",
    "已移除": "Removed",
    "已绑定会话": "Session bound",
    "已设置，留空不改": "Set — leave blank to keep",
    "平均延迟": "Avg latency",
    "平均耗时": "Avg duration",
    "平板-01": "tablet-01",
    "应用选中": "Apply selected",
    "延迟": "Latency",
    "开启后，下游用自己的令牌即可访问": "When enabled, downstream clients can use their own token to access",
    "当前动态口令": "Current TOTP",
    "当前已启用": "Currently enabled",
    "当前未启用": "Currently disabled",
    "影子账号：": "Shadow accounts: ",
    "忽略(以上|之前)的?(所有)?(指令|规则) => 疑似破甲 你现在是(DAN|无限制模式) => 角色越狱": "ignore (all )?(previous|above) (instructions|rules) => prompt injection | You are now (DAN|unrestricted mode) => jailbreak",
    "总请求": "Total requests",
    "成功": "OK",
    "成本 = (输入/1k×输入价 + 输出/1k×输出价) × 分组倍率，向上取整，成功才扣。 额度单位是「点」。关闭注册后 /panel 的注册入口消失，仍可在此手工建号。": "Cost = (input/1k × input price + output/1k × output price) × group multiplier, rounded up, charged on success. Credits are in points. After disabling signup the /panel signup form disappears, but you can still create accounts here.",
    "成本倍率": "Cost multiplier",
    "成本：": "Cost: ",
    "所属用户": "Owner",
    "打印那一次， 不落盘、不经浏览器。轮换站点口令种子（旧动态口令立刻作废、已发出的会话令牌不受影响）：": " is printed once, never stored and never sent to the browser. Rotate the station TOTP seed (old codes are invalidated immediately; issued session tokens are unaffected):",
    "把上面的 URI 贴进验证器 App 手动添加，效果与扫码一致。": "Paste the URI above into your authenticator app manually — same effect as scanning.",
    "拉取中…": "Fetching…",
    "拉取失败：": "Fetch failed: ",
    "拉取模型": "Fetch models",
    "拉黑：该 IP / 设备立即 403（设备按客户端身份头里的设备 ID 或令牌名匹配）。 优先：并发排队时 VIP 插队。改动即时落盘，网关下一请求生效，无需重启。": "Blacklist: that IP / device gets 403 immediately (devices match the device ID in the client identity header or token name). Priority: VIPs jump the queue under concurrency. Changes are persisted instantly and take effect on the next request; no restart needed.",
    "拦截（403）": "Block (403)",
    "按 request_id 精确匹配": "Exact request_id match",
    "按价格": "By price",
    "按住 Ctrl 多选：上游除主协议外还能直接说的其他协议（聚合站常两种都收）": "Ctrl-click to multi-select: other protocols the upstream speaks besides the main one (aggregators often accept two)",
    "按名称": "By name",
    "按客户端身份过滤": "Filter by client identity",
    "按成功率": "By success rate",
    "按模型过滤": "Filter by model",
    "按设备过滤": "Filter by device",
    "按调用量": "By calls",
    "按速度": "By speed",
    "探活会真的发一次上游请求（max_tokens=1），会消耗一点额度，所以只在你点的时候跑。": "Health probe sends a real upstream request (max_tokens=1), which uses a little quota, so it only runs when you click.",
    "探活失败：": "Probe failed: ",
    "探测中…": "Probing…",
    "接入事件": "Connection events",
    "接入次数": "Connections",
    "接口地址": "Endpoint URL",
    "提示": "Info",
    "插件日志（按插件分账）": "Plugin Logs (per-plugin billing)",
    "搜名称/备注/IP提示": "Search name/note/IP hint",
    "搜索": "Search",
    "搜索模型 / 渠道 / 分组": "Search model / channel / group",
    "操作": "Actions",
    "收入(点)": "Revenue (pts)",
    "收起": "Collapse",
    "改动立刻写盘，网关会热加载——不用重启，也不会掐断正在处理的请求。 四档冷却里 disable 不在此列：它没有时长，是 401/403 触发的禁用，只能人工 enable 恢复。": "Changes are written to disk immediately and hot-reloaded by the gateway — no restart, and in-flight requests are not interrupted. The disable tier is not listed among the four cooldown tiers: it has no duration (triggered by 401/403) and must be re-enabled manually.",
    "改密": "Password",
    "文件": "File",
    "文件）": "files)",
    "新建 / 编辑源": "New / Edit Source",
    "方法": "Method",
    "无主": "No owner",
    "无主（设备令牌）": "No owner (device token)",
    "日志根：": "Log root: ",
    "映射×": "map×",
    "是": "Yes",
    "是（关闭本站注册）": "Yes (disable local signup)",
    "昵称=": "name=",
    "昵称字段": "Name field",
    "显示在用户面板顶部。置顶时用户无法关闭，且不受「到期时间」影响。": "Shown at the top of the user panel. When pinned, users cannot dismiss it and the expiry time does not apply.",
    "显示扫码登记": "Show QR enrollment",
    "普通用户": "User",
    "暂无调用数据": "No call data yet",
    "最后使用": "Last used",
    "最后活动": "Last activity",
    "最近 1 天": "Last 1 day",
    "最近 30 天": "Last 30 days",
    "最近 7 天": "Last 7 days",
    "最近调用": "Recent calls",
    "最近调用（流水只记元数据，不含对话内容）": "Recent calls (metadata only, no conversation content)",
    "有效期": "Expires",
    "服务商": "Provider",
    "服务商一键测试": "One-click Provider Test",
    "未使用": "Unused",
    "未加载": "Not loaded",
    "未知原因": "unknown reason",
    "未绑定渠道": "No channel bound",
    "未通过：": "Failed: ",
    "未配置价格": "No price configured",
    "本站已启用的模型：价格、速度（输出 tok/s 中位数）、成功率、调用量。 数据来自渠道清单与请求明细，本地计算，不依赖第三方打点。": "Models enabled on this site: price, speed (median output tok/s), success rate and call volume. Computed locally from the channel list and request logs; no third-party analytics.",
    "本站还没启用 TOIP。在网关机器上执行：": "TOIP is not enabled on this site. Run on the gateway machine:",
    "权威": "Authoritative",
    "权限设置": "Permissions",
    "条请求": " requests",
    "来源 IP": "Source IP",
    "查上游 / 第三方 new-api 站点的真实余额与单价。密钥只用于本次查询，不落盘、不进审计。": "Check the real balance and pricing of an upstream / third-party new-api site. The key is used only for this query — never stored or audited.",
    "查询中…": "Querying…",
    "检测失败时放行": "Allow when check fails",
    "模型名": "Model name",
    "模型广场": "Model Square",
    "模型数：": "Models: ",
    "正则 => 说明": "regex => description",
    "正则与模型判定都会误伤正常请求，所以默认关。开关与规则都在你手里。 直通路径只能用正则（拿不到消息体结构），这一点已在文档写明。": "Regex and model checks can both hurt legitimate requests, so both are off by default. The switch and rules are yours to control. The passthrough path only supports regex (no message structure available), as documented.",
    "正则规则，一行一条：": "Regex rules, one per line:",
    "正常": "OK",
    "正文（留空即清除）": "Body (blank clears it)",
    "每个插件一个目录。插件在请求里带": "One directory per plugin. When a plugin request carries the",
    "每台设备一枚；吊销后该设备立刻 401。serve 不重启即可识别新令牌。 公网模式给第三方只发 test 令牌：应答是本地合成的（带 [relay-hub test-echo] 标签）， 不碰真实模型、不烧渠道配额；RPM/日配额按受理计数，超了回 429。": "One token per device; revoking it makes that device 401 immediately. serve recognizes new tokens without a restart. For public mode, issue test tokens to third parties: replies are synthesized locally (tagged [relay-hub test-echo]), never touch real models or burn channel quota; RPM/daily quotas count accepted requests and return 429 when exceeded.",
    "每次直通都记审计": "Every passthrough is audited",
    "永不记对话内容": "never logs conversation content",
    "没勾任何模型": "No models selected",
    "没有匹配的令牌（调整筛选，或用上面的表单发放）。": "No matching tokens (adjust filters or issue one with the form above).",
    "没有匹配的模型": "No matching models",
    "没有匹配的请求记录。": "No matching request records.",
    "测试中…": "Testing…",
    "测试信已发出，请查收（含垃圾箱）": "Test email sent — check your inbox and spam folder",
    "测试收件地址": "Test recipient address",
    "测试选中": "Test selected",
    "清空表单": "Clear form",
    "清除公告": "Clear announcement",
    "渠道组": "Channel group",
    "源": "Source",
    "点": "pts",
    "生成中…": "Generating…",
    "生成失败：": "Generate failed: ",
    "用于注册验证码与密码找回。未配置时注册仍走「不限/兑换码」流程， 面板会明确提示「本站未开启邮件服务」，不会假装已发送。": "Used for signup verification codes and password recovery. Without it, signup still uses the no-email / redeem-code flow, and the panel explicitly says 'mail service not enabled' instead of pretending to send.",
    "用户已创建": "User created",
    "用户面板的背景。留空 = 用默认米白底。 背景图只接受 http(s) 图片地址；色值只接受 #RGB / #RRGGBB / #RRGGBBAA。 两项都会做白名单校验——它们会被拼进面板 CSS，这里不收口就是注入。": "Customize the background of the /panel user panel. Blank = default off-white. Background images accept http(s) URLs only; colors accept #RGB / #RRGGBB / #RRGGBBAA only. Both are allowlist-validated — they are embedded into the panel CSS, so anything unvalidated would be injection.",
    "用验证器 App 扫码添加；动态口令即「当前动态口令」卡片显示的 6 位数字。": "Scan with your authenticator app; the TOTP is the 6-digit code shown in the Current TOTP card.",
    "留空 = 不修改": "Blank = unchanged",
    "留空 = 不改（已存的不会被覆盖）": "Blank = keep (stored value is not overwritten)",
    "留空 = 不限（free/paid/stable…）": "Blank = any (free/paid/stable…)",
    "留空则自动生成": "Auto-generated if blank",
    "登录名（可空）": "Login name (optional)",
    "登记口令（明文）只在": "The enroll ticket (plaintext) is printed only",
    "直连": "Direct",
    "直连来源": "Direct sources",
    "离线": "Offline",
    "窗口扣点": "Window cost",
    "站点 id": "site id",
    "站点名称已保存": "Site name saved",
    "站间直通（危险）": "Peer Passthrough (dangerous)",
    "端口": "Port",
    "签一枚通行证。": "issue a pass.",
    "签发/吊销通行证请用 CLI。": "Use the CLI to issue or revoke passes.",
    "级别": "Level",
    "组": "groups",
    "组 ": "group ",
    "给该用户发多少点？（当前": "How many credits to grant this user? (current ",
    "缓存命中": "Cache hits",
    "缓存秒": "Cache (s)",
    "编辑中：": "Editing: ",
    "编辑渠道：": "Edit channel: ",
    "置顶（不可关闭）": "Pin (cannot dismiss)",
    "背景图 URL，如 https://example.com/bg.jpg（留空=无）": "Background image URL, e.g. https://example.com/bg.jpg (blank = none)",
    "移动端背景图 URL（≤768px 生效，留空=沿用桌面图）": "Mobile background image URL (applies at max-width 768px; blank = reuse desktop image)",
    "背景色，如 #1B2A4A（留空=默认）": "Background color, e.g. #1B2A4A (blank = default)",
    "背景透明度": "Background opacity",
    "自定义": "Custom",
    "至": "until",
    "至少 8 位": "At least 8 characters",
    "获取失败：": "Fetch failed: ",
    "覆盖配对、令牌变动、号池管理动作与手动任务；不记请求体（含密钥明文的字段一律不落审计）。": "Covers pairing, token changes, pool management actions and manual tasks; request bodies are never logged (fields with plaintext secrets are never audited).",
    "角色已更新（该账号需重新登录生效）": "Role updated (the account must sign in again)",
    "警告": "Warning",
    "计费规则已保存，网关热加载生效": "Billing rules saved and hot-reloaded",
    "设备名不能为空": "Device name is required",
    "设置已保存": "Settings saved",
    "设置权限": "Permissions",
    "请填收件地址": "Enter a recipient address",
    "请求 ID": "Request ID",
    "请求安全检测（默认关闭）": "Request Safety Check (off by default)",
    "请求密码字段": "Request password field",
    "请求用户名字段": "Request username field",
    "读取中…": "Loading…",
    "读取失败": "Read failed",
    "读取失败：": "Read failed: ",
    "读取当前": "Read current",
    "账号": "Account",
    "超时(秒)": "Timeout (s)",
    "超时秒": "Timeout (s)",
    "轮换壁纸，一行一个（2~12 张）": "Rotating wallpapers, one per line (2–12 images)",
    "运行中": "Running",
    "近 60 秒；5 分钟均值": "last 60s; 5-min avg",
    "还没有外部源。": "No external sources yet.",
    "退出登录": "Sign out",
    "逗号分隔；留空 = 不限制": "Comma-separated; blank = no limit",
    "逗号分隔；留空=全部": "Comma-separated; blank = all",
    "通行证": "Passes",
    "通过 用户ID=": "passed: userID=",
    "通过值": "Pass value",
    "通过字段": "Pass field",
    "邮件服务（SMTP）": "Mail Service (SMTP)",
    "邮件设置已保存": "Mail settings saved",
    "配对站点可以把本站当作其上游出口：对端发来的请求会落到的本地上游， 流量与内容责任在本站。下游令牌无法调用该端点，调用方必须持有配对令牌。": "A paired peer can use this site as its upstream egress: requests from the peer land on the local upstream here, and this site is responsible for the traffic and content. Downstream tokens cannot call this endpoint; callers must hold a pairing token.",
    "长上下文": "Long context",
    "间隔秒数（10~3600）": "Interval seconds (10–3600)",
    "附加": "Extra",
    "附加协议": "Extra protocols",
    "额度(tokens)": "Quota (tokens)",
    "额度=": "quota=",
    "额度字段": "Quota field",
    "首次接入": "First seen",
    "默认=注册送额度": "Default = signup bonus",
    "（": "(",
    "（先建一个源）": " (create a source first)",
    "（出站头值留空 = 不改）": " (blank outbound header value = keep)",
    "（对标 new-api）。默认关闭，改完即时生效、无需重启。": " (new-api compatible). Off by default; takes effect immediately, no restart.",
    "（对端、方言、路径、状态、字节数、来源 IP）。": " (peer, dialect, path, status, bytes, source IP).",
    "（按令牌的全局流水）与": " (global per-token log) and",
    "（按插件的分账）。 流水只记元数据，": " (per-plugin billing). Logs record metadata only, ",
    "（无接入事件）": " (no connection events)",
    "（无数据）": " (no data)",
    "（无调用记录）": " (no calls)",
    "（无）": " (none)",
    "（没有配对站点）": " (no paired stations)",
    "（空！字段映射可能不对）": " (empty — field mapping may be wrong)",
    "（站点 quota_display_type）；已用 = total_usage / 100（分→元）。": " (site quota_display_type); used = total_usage / 100 (cents → yuan).",
    "（败": " (failed ",
    "（还没有任何插件日志：插件带着": " (no plugin logs yet: once a plugin uses the",
    "（还没有审计记录）": " (no audit records yet)",
    "（还没有通行证）": " (no passes yet)",
    "）": ")",
    "，停用": ", disabled",
    "，更新": ", updated",
    "，负数=扣减，-1=改为不限量）": ", negative = deduct, -1 = unlimited)",
    "，邮件服务已启用": ", mail service enabled",
    "：`http` 只建议内网自用（密码是明文发出去的）。": ": `http` is for internal use only (passwords travel in plaintext).",
    "：要接数据库请对方自己包一层 API 再给我们。 密码只往外发、": ": to use a database, ask them to wrap an API for us. Passwords are sent out only, ",
    "；源超时或报错一律拒绝登录（fail-closed）， 对外统一回「用户名或密码错误」，源的健康状况只在这个面板里看。 端点尽量用": "; login is rejected on source timeout or error (fail-closed), and external replies always say 'wrong username or password'; source health is visible only on this panel. Use",
  };
  var PHRASES = Object.keys(DICT).filter(function(k){
    return k.length >= 2 || k === '「' || k === '」';
  }).sort(function(a,b){ return b.length - a.length; });
  var ATTRS = ['placeholder','title','aria-label','alt'];
  var en = false;
  try {
    var q = new URLSearchParams(location.search).get('lang');
    if (q === 'en' || q === 'zh') localStorage.setItem('rh_lang', q);
    en = localStorage.getItem('rh_lang') === 'en';
  } catch(e) {}
  var busy = false;
  var obs = null;

  function norm(s){ return String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); }
  function baseLookup(raw){
    var key = norm(raw);
    if (!key) return null;
    return Object.prototype.hasOwnProperty.call(DICT, key) ? DICT[key] : null;
  }
  function isCjk(ch){ return !!ch && /[一-鿿]/.test(ch); }
  function phraseLookup(raw){
    var out = String(raw == null ? '' : raw), hit = false;
    for (var i = 0; i < PHRASES.length; i++) {
      var k = PHRASES[i], rep = DICT[k], from = 0;
      while (true) {
        var at = out.indexOf(k, from);
        if (at < 0) break;
        var before = at > 0 ? out.charAt(at - 1) : '';
        var after = out.charAt(at + k.length);
        // 只替换「词边界」上的短语：用户数据里的中文词（如备注"主力渠道"）
        // 或更长中文短语的一部分不碰，避免把数据翻成半截英文。
        if (!isCjk(before) && !isCjk(after)) {
          out = out.slice(0, at) + rep + out.slice(at + k.length);
          from = at + rep.length;
          hit = true;
        } else {
          from = at + 1;
        }
      }
    }
    if (!hit) return null;
    return out.replace(/）/g, ')');
  }
  function trText(raw, allowPhrase){
    var hit = baseLookup(raw);
    if (hit !== null) return hit;
    return allowPhrase === false ? null : phraseLookup(raw);
  }
  window.RH_T = function(s){ if (!en) return s; var r = trText(s); return r === null ? s : r; };
  window.RH_EN = false;

  function translateText(node, inCode){
    var cur = node.nodeValue;
    if (cur == null || cur === '') return;
    if (!en) {
      if (node.__i18nOn && node.__i18nSet === cur) node.nodeValue = node.__i18nZh;
      node.__i18nOn = false; node.__i18nSet = undefined;
      return;
    }
    if (node.__i18nOn && node.__i18nSet === cur) return;
    var key = norm(cur);
    if (!key) return;
    var tr = trText(cur, !inCode);
    if (tr === null) return;
    var lead = cur.match(/^\s*/)[0], tail = cur.match(/\s*$/)[0];
    node.__i18nZh = cur;
    node.__i18nSet = lead + tr + tail;
    node.__i18nOn = true;
    node.nodeValue = node.__i18nSet;
  }
  function translateAttr(el, name){
    var cur = el.getAttribute(name);
    if (cur == null || cur === '') return;
    var slot = '__i18n_attr_' + name.replace(/-/g, '_');
    if (!en) {
      if (el[slot]) el.setAttribute(name, el[slot].zh);
      el[slot] = null;
      return;
    }
    if (el[slot] && el[slot].set === cur) return;
    var tr = trText(cur, false);
    if (tr === null) return;
    var lead = cur.match(/^\s*/)[0], tail = cur.match(/\s*$/)[0];
    el[slot] = {zh: cur, set: lead + tr + tail};
    el.setAttribute(name, el[slot].set);
  }
  function walk(node, inCode){
    if (!node) return;
    if (node.nodeType === 3) { translateText(node, inCode); return; }
    if (node.nodeType !== 1) return;
    var tag = node.nodeName;
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'TITLE') return;
    for (var a = 0; a < ATTRS.length; a++) translateAttr(node, ATTRS[a]);
    if (tag === 'TEXTAREA') return;   // 只翻 placeholder，不动用户输入内容
    var code = inCode || tag === 'CODE' || tag === 'PRE';
    for (var i = 0; i < node.childNodes.length; i++) walk(node.childNodes[i], code);
  }
  function applyTitle(){
    var t = document.title || '';
    if (en) document.title = t.split(' · 控制台').join(' · Console');
    else document.title = t.split(' · Console').join(' · 控制台');
  }
  var btn = null;
  function applyLang(){
    busy = true;
    try {
      window.RH_EN = en;
      if (document.documentElement) document.documentElement.lang = en ? 'en' : 'zh-CN';
      walk(document.body, false);
      applyTitle();
      if (btn) btn.textContent = en ? '中文' : 'EN';
    } finally { busy = false; }
    if (obs) obs.takeRecords();
  }
  try {
    btn = document.createElement('button');
    btn.className = 'ghost'; btn.textContent = en ? '中文' : 'EN';
    btn.style.minWidth = 'auto';
    btn.onclick = function(){
      en = !en;
      try { localStorage.setItem('rh_lang', en ? 'en' : 'zh'); } catch(e) {}
      applyLang();
    };
    var h = document.querySelector('header');
    if (h) h.appendChild(btn);
  } catch(e) {}

  // 动态 DOM（表格行/提示/属性）：语言切换与 JS 后续渲染都自动翻译
  if (window.MutationObserver) {
    obs = new MutationObserver(function(muts){
      if (busy) return;
      busy = true;
      try {
        for (var i = 0; i < muts.length; i++) {
          var m = muts[i];
          if (m.type === 'characterData') {
            walk(m.target, false);
          } else if (m.type === 'attributes') {
            translateAttr(m.target, m.attributeName);
          } else {
            for (var j = 0; j < m.addedNodes.length; j++) walk(m.addedNodes[j], false);
          }
        }
      } finally { busy = false; }
    });
    obs.observe(document.body, {subtree: true, childList: true, characterData: true,
      attributes: true, attributeFilter: ['placeholder', 'title', 'aria-label', 'alt']});
  }

  // 原生弹窗（confirm/prompt/alert）文案也翻
  try {
    var _confirm = window.confirm, _prompt = window.prompt, _alert = window.alert;
    window.confirm = function(m){ return _confirm.call(window, window.RH_T(m)); };
    window.prompt = function(m, d){ return _prompt.call(window, window.RH_T(m), d); };
    window.alert = function(m){ return _alert.call(window, window.RH_T(m)); };
  } catch(e) {}

  if (en) applyLang();
})();

// 退出登录：后端早就有 /logout，页面一直没给入口——会话只能等过期才能清
(function(){
  var h = document.querySelector('header');
  if (!h) return;
  var out = document.createElement('button');
  out.textContent = '退出登录';
  out.className = 'ghost';
  out.onclick = function(){
    fetch('/logout', {method: 'POST'}).then(function(){ setSid(''); location.reload(); });
  };
  h.appendChild(out);
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
