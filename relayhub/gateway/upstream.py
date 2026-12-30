"""真实上游调用 + 协议转换。

为什么必须有协议转换：上游可能是 OpenAI 形态的自托管模型/网关，也可能是
**Anthropic Messages** 形态的渠道。所以中转站要能：
    入站 anthropic-messages  →  上游 anthropic-messages   （原样透传）
    入站 anthropic-messages  →  上游 openai-chat          （双向翻译，含流式）
第二条是号池能覆盖到 OpenAI 生态的关键。

支持：Anthropic ⇄ OpenAI 的 `tools` / `tool_use` / `tool_calls` 互译（参考 OneAPI
`relay-convert.go` 的 Inbound→IR→Outbound 思路：网关内部只认 Anthropic 一种 IR，
出站/入站各做一次协议适配）。图片块双向互译（base64 / url 两种 source 都认），
`tool_result` 内嵌的图在 OpenAI 侧翻成 `image_url` parts；认不出的形状才显式报错，
绝不让它静默缺席。
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit

from . import gemini_api
from . import connpool
from .pool import (
    AUTH_MODE_BEARER,
    PROTOCOL_ANTHROPIC,
    PROTOCOL_GEMINI_API,
    PROTOCOL_OPENAI_CHAT,
    UpstreamKey,
    key_speaks_model,
)

ANTHROPIC_VERSION = "2023-06-01"

# 能走同步/流式翻译链路的三种出站方言（openai-responses 由原生直通单独处理）
_OUTBOUND_WANTED = (PROTOCOL_ANTHROPIC, PROTOCOL_OPENAI_CHAT, PROTOCOL_GEMINI_API)


def outbound_protocol(key: UpstreamKey, model: str | None, wanted: str = "") -> str:
    """本次出站用哪种方言。

    多协议上游（new-api 等）同一模型常同时支持 chat / messages / gemini：
    下游用什么方言、渠道对该模型原生支持它，就按原生方言出站（内部 IR 本就是
    Anthropic 形态，走 /messages 等于零翻译）；否则回落渠道主协议走翻译。
    """
    if wanted in _OUTBOUND_WANTED and key_speaks_model(key, wanted, model):
        return wanted
    return key.protocol

# OpenAI 客户端基本不传 max_tokens，而 Anthropic 的 max_tokens 是必填字段。
# 与其让上游回一句 "max_tokens: field required"，不如给个保守默认值。
DEFAULT_MAX_TOKENS = 4096

_FINISH_REASON_MAP = {
    "stop": "end_turn",
    "length": "max_tokens",
    "content_filter": "end_turn",
    "tool_calls": "tool_use",
}


class UpstreamError(RuntimeError):
    """上游调用失败。retryable 决定是否计入熔断。"""

    def __init__(
        self, status: int, message: str, retryable: bool, retry_after: int | None = None
    ) -> None:
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status
        self.detail = message
        self.retryable = retryable
        # 上游限流/过载时给的退避秒数，原样透传给下游（别让客户端瞎重试）。
        self.retry_after = retry_after


@dataclass
class UpstreamReply:
    message: dict[str, Any]
    tokens_in: int
    tokens_out: int
    # 缓存命中（Anthropic cache_read/creation；OpenAI cached_tokens 折进 read）
    cache_read: int = 0
    cache_creation: int = 0


_TRACE_PATH: Path | None = None


def set_trace_usage(path: Path | None) -> None:
    """开关「上游 usage 原样记录」。只记 usage 元数据，**不含任何请求/应答内容**。

    为什么需要：缓存命中一直记 0 时，分不清是「上游根本没缓存」还是
    「我们没认它返回的字段」。开这个开关跑一次真实请求，答案立刻清楚。
    """
    global _TRACE_PATH
    _TRACE_PATH = path


def _trace_usage(usage: dict[str, Any], where: str) -> None:
    if _TRACE_PATH is None or not usage:
        return
    try:
        with open(_TRACE_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"where": where, "usage": usage}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def tool_usage_from_usage(usage):
    """从 usage 里取「计费口径」的工具次数：(搜索, 抓取, 图片搜索)。

    DeepSeek 的 server_tool_use 里有两组长得像的字段：
      * web_search_requests / web_fetch_requests —— 结果块数量，含错误块，仅供展示
      * tool_search / tool_fetch / tool_image_search —— **计费次数**
    一次搜索调用可能含多个查询词，按查询词计数。取错字段会少算搜索、多算抓取。
    """
    if not isinstance(usage, dict):
        return 0, 0, 0
    block = usage.get("server_tool_use")
    if not isinstance(block, dict):
        block = usage
    try:
        return (
            int(block.get("tool_search") or 0),
            int(block.get("tool_fetch") or 0),
            int(block.get("tool_image_search") or 0),
        )
    except (TypeError, ValueError):
        return 0, 0, 0



def cache_from_usage(usage: dict[str, Any]) -> tuple[int, int]:
    """从 usage 提取缓存命中量。

    三种口径都要认，否则会把「上游明明命中了」记成 0，缓存报表永远是假的：
      * Anthropic 原生：`cache_read_input_tokens` / `cache_creation_input_tokens`
      * DeepSeek 兼容：顶层 `prompt_cache_hit_tokens`（命中）
      * OpenAI 兼容：`prompt_tokens_details.cached_tokens`
    """
    read = int(usage.get("cache_read_input_tokens") or 0)
    creation = int(usage.get("cache_creation_input_tokens") or 0)
    if not read:
        # DeepSeek 风格：顶层字段，不是 prompt_tokens_details
        read = int(usage.get("prompt_cache_hit_tokens") or 0)
    if not read:
        details = usage.get("prompt_tokens_details") or {}
        read = int(details.get("cached_tokens") or 0) if isinstance(details, dict) else 0
    return read, creation


# ---------------------------------------------------------------- 基础工具


def normalize_base(base_url: str) -> str:
    """与常见客户端一致：不以 /v1 结尾就补 /v1。"""
    trimmed = base_url.strip().rstrip("/")
    if not trimmed:
        raise ValueError("base_url 为空")
    return trimmed if trimmed.lower().endswith("/v1") else f"{trimmed}/v1"


def _open(key: UpstreamKey, path: str, timeout: float) -> tuple[HTTPConnection, str]:
    parts = urlsplit(key.base_url)
    scheme = parts.scheme.lower() or "http"
    if scheme not in ("http", "https"):
        raise UpstreamError(0, f"不支持的 scheme：{key.base_url}", retryable=False)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if scheme == "https" else 80)
    # 连接池复用：同线程同 (scheme/host/port) 复用 TCP+TLS，省掉每次握手的固定开销。
    # 见 connpool.py；连接非线程安全，故池按线程隔离。
    connection = connpool.acquire(scheme, host, port, timeout)
    # 请求目标用 origin-form（仅路径）：http.client 对绝对 URL 会原样发出
    # 「POST http://host/... HTTP/1.1」，严格的 origin server 会回 404 空响应体。
    base_path = parts.path.rstrip("/")
    if not re.search(r"/v\d+$", base_path, re.IGNORECASE):
        # base_url 没带版本段才补 /v1：显式写了 /v1、/v4（智谱）等就尊重原样，
        # 否则智谱的 /api/paas/v4 会被改写成 /api/paas/v4/v1 直接 404。
        base_path = f"{base_path}/v1"
    target = f"{base_path}{path}"
    if parts.query:
        # base_url 自带的 query 必须原样带到上游（如 ?app_version=…、
        # 各家网关的 ?api-version=）。这里曾经只取 parts.path，query 被静默丢掉——
        # 上游要么按缺参报 400，要么走默认分支，排查时完全看不出问题出在拼 URL。
        target = f"{target}{'&' if '?' in target else '?'}{parts.query}"
    return connection, target


def _auth_headers(
    key: UpstreamKey,
    accept_sse: bool,
    access_token: str | None = None,
    trace_headers: dict[str, str] | None = None,
    protocol: str | None = None,
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    # 多协议出站时鉴权头要按「本次方言」走，而不是渠道主协议：
    # 主协议是 openai-chat 的渠道这次走 /messages，就得发 x-api-key + version。
    proto = protocol or key.protocol
    if key.auth_mode == AUTH_MODE_BEARER:
        # ANTHROPIC_AUTH_TOKEN 风格的上游：协议是 Anthropic 但凭证是 Bearer
        headers["Authorization"] = f"Bearer {key.api_key}"
    elif proto == PROTOCOL_ANTHROPIC:
        headers["x-api-key"] = key.api_key
        headers["anthropic-version"] = ANTHROPIC_VERSION
    else:
        headers["Authorization"] = f"Bearer {key.api_key}"
    if key.extra_headers:
        # 渠道级额外头（Claude Code OAuth 的 anthropic-beta 等）最后合并，可覆盖默认
        headers.update(key.extra_headers)
    if trace_headers:
        # 链路标识（Via / X-Relay-Hub-Hops / X-Request-ID）最后合并：
        # 让转发链路可观测，也是环路检测的最强信号
        headers.update(trace_headers)
    headers["Accept"] = "text/event-stream" if accept_sse else "application/json"
    return headers


def _retryable(status: int) -> bool:
    """计入分级冷却的上游失败：429（soft 档）、5xx/连不上（err 档）、
    401/403（disable 档——重试同一个 Key 没有意义，但也不能让它装作健康
    继续接流量，必须熔断等人工处理）。其余 4xx 是请求本身的问题（不计）。"""
    if status == 0:
        return True
    if status in (401, 403):
        return True
    return status == 429 or status >= 500


def _iter_lines(response: Any) -> Iterator[bytes]:
    while True:
        line = response.readline()
        if not line:
            return
        yield line


_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{6,}|rht_[A-Za-z0-9_\-]{6,}|rhe_[A-Za-z0-9_\-]{6,}"
    r"|Bearer\s+[A-Za-z0-9._\-]{6,}|x-api-key['\"]?\s*[:=]\s*[A-Za-z0-9._\-]{6,})",
    re.I,
)


def scrub_secrets(text: str) -> str:
    """上游错误体可能回显我们发过去的凭证，绝不能原样带给下游。"""
    return _SECRET_RE.sub("***", text)


def _retry_after(response: Any) -> int | None:
    """解析 Retry-After（只认秒数；HTTP-date 形式放弃，宁可不下发也别给错值）。"""
    try:
        header = response.getheader("Retry-After")
    except (AttributeError, OSError):
        return None
    if not header:
        return None
    try:
        value = int(str(header).strip())
    except ValueError:
        return None
    return value if 0 <= value <= 86400 else None


def _read_error(response: Any) -> str:
    try:
        raw = response.read()
    except OSError:
        return "<读取错误响应失败>"
    text = raw.decode("utf-8", errors="replace").strip()
    return scrub_secrets(text[:400]) or "<空响应体>"


# ---------------------------------------------------------------- 请求翻译

# Anthropic ⇄ OpenAI 的工具 schema 是公开标准（OneAPI 的 relay-convert.go 也是这套），
# 这里照着它实现：
#   Anthropic tools:[{name,description,input_schema}]   ⇄
#   OpenAI   tools:[{type:"function",function:{name,description,parameters}}]
#   Anthropic content tool_use:{type,id,name,input}     ⇄
#   OpenAI   message.tool_calls:[{id,type:"function",function:{name,arguments(JSON 串)}}]
#   Anthropic content tool_result:{type,tool_use_id,content} ⇄
#   OpenAI   message(role:"tool"):{tool_call_id,content}


def _anthropic_text(content: Any) -> str:
    """从 Anthropic 的 content（str 或块数组）里抽出纯文本；忽略 tool_use/tool_result 等块。"""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    return "".join(
        part.get("text", "")
        for part in content
        if isinstance(part, dict) and part.get("type") == "text"
    )


# Anthropic 自家的服务端工具：它们不是 function 调用，要映射成 web_search_options
# 之类的原生开关，不能当普通工具翻译。其余未知类型（例如上游自定义的搜索开关）
# 一律原样透传——静默丢弃会让「开了联网搜索」变成「模型什么都没做」，比报错更难查。
_ANTHROPIC_SERVER_TOOL_PREFIXES = (
    "web_search", "computer", "bash", "text_editor", "code_execution", "memory", "tool_search",
)


def _is_anthropic_server_tool(tool: dict[str, Any]) -> bool:
    kind = str(tool.get("type") or "")
    return any(kind.startswith(prefix) for prefix in _ANTHROPIC_SERVER_TOOL_PREFIXES)


def _anthropic_tools_to_openai(tools: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        # 服务端工具（web_search_*/computer_* 等）不是 function 调用，别硬翻译成
        # 空参数的 function——那会让 OpenAI 上游收到一个必然误触发的假工具。
        # 它们由调用方（to_openai_request）映射成 web_search_options 之类的原生开关。
        if tool.get("type") not in (None, "", "custom"):
            if _is_anthropic_server_tool(tool):
                continue
            out.append(dict(tool))
            continue
        params = tool.get("input_schema") or {"type": "object", "properties": {}}
        out.append(
            {
                "type": "function",
                "function": {
                    "name": tool.get("name"),
                    "description": tool.get("description", ""),
                    "parameters": params,
                },
            }
        )
    return out


def _anthropic_image_to_openai(source: Any) -> dict[str, Any] | None:
    """Anthropic image 块的 source → OpenAI image_url part；无法识别返回 None。"""
    if not isinstance(source, dict):
        return None
    if source.get("type") == "base64":
        media = str(source.get("media_type") or "image/png")
        data = str(source.get("data") or "")
        if not data:
            return None
        return {"type": "image_url", "image_url": {"url": f"data:{media};base64,{data}"}}
    if source.get("type") == "url":
        url = str(source.get("url") or "")
        if not url:
            return None
        return {"type": "image_url", "image_url": {"url": url}}
    return None


def _openai_image_to_anthropic(image_url: Any) -> dict[str, Any] | None:
    """OpenAI image_url part → Anthropic image 块；无法识别返回 None。

    data URL 拆成 base64 source；http(s) URL 走 Anthropic 的 url source。
    """
    url = ""
    if isinstance(image_url, dict):
        url = str(image_url.get("url") or "")
    elif isinstance(image_url, str):
        url = image_url
    if not url:
        return None
    if url.startswith("data:"):
        head, _, data = url.partition(",")
        media = head[5:].split(";", 1)[0] or "image/png"
        if not data:
            return None
        return {"type": "image", "source": {"type": "base64", "media_type": media, "data": data}}
    if url.startswith(("http://", "https://")):
        return {"type": "image", "source": {"type": "url", "url": url}}
    return None


def _openai_file_to_anthropic(part: Any) -> dict[str, Any] | None:
    """OpenAI 的 file 内容块 → Anthropic document 块。

    chat 的 file part 形如 {"type":"file","file":{"filename":...,"file_data":"data:application/pdf;base64,..."}}；
    Responses 的 input_file 则是把 file_id/file_data 放在顶层。两种都收：
      * file_id（Files API 引用）Anthropic 方言没有对应概念 → 400 说清楚，不静默丢；
      * data URL：application/pdf → base64 document；text/* → text document（base64 先解码）；
        image/* → image 块；
      * 裸文本 → text document。
    """
    file_obj = part.get("file") if isinstance(part, dict) and isinstance(part.get("file"), dict) else part
    if not isinstance(file_obj, dict):
        raise UpstreamError(400, "无法识别的 file 内容块", False)
    if file_obj.get("file_id") and not file_obj.get("file_data"):
        raise UpstreamError(
            400,
            "file 块带 file_id 时无法翻译为 Anthropic 方言；"
            "请直接传 file_data（data URL），或先用 /v1/tools/ocr 取文本",
            False,
        )
    raw = file_obj.get("file_data")
    if not isinstance(raw, str) or not raw.strip():
        raise UpstreamError(400, "file 块缺少 file_data，无法翻译", False)
    raw = raw.strip()
    if not raw.startswith("data:"):
        return {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": raw}}
    head, _, data = raw.partition(",")
    media = (head[len("data:"):].split(";", 1)[0] or "").strip().lower()
    is_b64 = ";base64" in head.lower()
    if not data:
        raise UpstreamError(400, "file 块的 data URL 为空", False)
    if media == "application/pdf":
        return {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": data}}
    if media.startswith("text/") or media in ("application/json", "application/xml"):
        text = data
        if is_b64:
            try:
                text = base64.b64decode(data).decode("utf-8")
            except Exception as exc:  # noqa: BLE001 - 解不开就报 400，别静默变空
                raise UpstreamError(400, f"file 块的 base64 文本解码失败：{exc}", False) from exc
        return {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": text}}
    if media.startswith("image/"):
        if is_b64:
            return {"type": "image", "source": {"type": "base64", "media_type": media, "data": data}}
        return {"type": "image", "source": {"type": "url", "url": raw}}
    raise UpstreamError(
        400, f"暂不支持把 {media or '未知类型'} 的 file 块翻译为 Anthropic 方言", False
    )


def _openai_functions_to_anthropic(specs: Any) -> list[dict[str, Any]]:
    """OpenAI 的 tools 或 legacy functions → Anthropic tools。

    tools 里每项包了一层 {function:{...}}；legacy functions 里直接是 {name,...}，
    用 `spec.get("function", spec)` 两种都兜住。
    """
    out: list[dict[str, Any]] = []
    for spec in specs or []:
        if not isinstance(spec, dict):
            continue
        func = spec.get("function", spec)
        if not func.get("name"):
            # 不是 function 形状（上游自定义的服务端工具开关）：原样透传，
            # 让目标上游自己判断。之前会捏出 name=null 的假工具，上游只能报 400。
            out.append(dict(spec))
            continue
        params = func.get("parameters") or {"type": "object", "properties": {}}
        out.append(
            {
                "name": func.get("name"),
                "description": func.get("description", ""),
                "input_schema": params,
            }
        )
    return out


def _parse_arguments(raw: Any) -> dict[str, Any]:
    """OpenAI 的 arguments 是 JSON 字符串；宽松解析：坏 JSON 当空对象，别让整条请求 500。"""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return {}


def _tool_result_content(content: Any) -> Any:
    """Anthropic tool_result 的 content → OpenAI tool 消息的 content。

    纯文本保持字符串（绝大多数上游只认这个形状）；**带图片时升级为块数组**——
    OpenAI 现行 API 的 tool 角色接受 text/image_url parts，截图类工具的结果图
    由此能到模型眼前。此前这里一律 `_anthropic_text` 摊平，工具返回的图被
    静默丢弃：不报错，只是模型永远看不到自己刚截的屏。
    """
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return _anthropic_text(content)
    text_parts: list[str] = []
    image_parts: list[dict[str, Any]] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            text_parts.append(str(block.get("text") or ""))
        elif block.get("type") == "image":
            image = _anthropic_image_to_openai(block.get("source"))
            if image is not None:
                image_parts.append(image)
    if not image_parts:
        return "".join(text_parts)
    out: list[dict[str, Any]] = []
    text = "".join(text_parts)
    if text.strip():
        out.append({"type": "text", "text": text})
    out.extend(image_parts)
    return out


def strip_private(payload: dict[str, Any]) -> dict[str, Any]:
    """去掉以 _ 开头的内部字段（如 _extras）：那是 IR 的私有载体，不能发给上游。"""
    return {k: v for k, v in payload.items() if not k.startswith("_")}


def _anthropic_outbound(payload: dict[str, Any]) -> dict[str, Any]:
    """发往 Anthropic 上游前清掉 IR 里 Anthropic 不认的 OpenAI 字段。

    `reasoning_effort` 是 OpenAI 方言字段：部分 Anthropic 风格上游会直接拒收
    （实测返回 5xx upstream gateway error）。档位已经
    在 to_anthropic_request 里翻成了原生 `thinking.budget_tokens`，这里只负责
    把原文残留去掉；OpenAI 方言出站走 to_openai_request，不受影响。
    """
    out = dict(payload)
    out.pop("reasoning_effort", None)
    caps = _claude_caps(out.get("model"))
    thinking = out.get("thinking")
    if (caps.get("adaptive") and not caps.get("legacy_enabled")
            and isinstance(thinking, dict) and str(thinking.get("type")) == "enabled"):
        # 4.7+ / 5.x 已拒绝旧式 enabled+budget_tokens：降级成 adaptive + effort，
        # 第三方客户端还在发旧字段时不至于直接 400。
        budget = int(thinking.get("budget_tokens") or 0)
        converted: dict[str, Any] = {"type": "adaptive"}
        for key in ("display",):
            if key in thinking:
                converted[key] = thinking[key]
        out["thinking"] = converted
        level = "high" if budget >= 16000 else ("medium" if budget >= 4000 else ("low" if budget > 0 else ""))
        if level:
            oc = out.get("output_config") if isinstance(out.get("output_config"), dict) else {}
            oc = dict(oc)
            if not str(oc.get("effort") or "").strip():
                oc["effort"] = level
            out["output_config"] = oc
    return out


# OpenAI reasoning_effort → Anthropic thinking.budget_tokens（0 = 不开思考）。
# 取值与 to_openai_request 的反向映射（>=16000 high / >=4000 medium / >0 low）对齐。
_EFFORT_BUDGETS = {
    "minimal": 1024,
    "low": 2048,
    "medium": 8192,
    "high": 16384,
    "xhigh": 32000,
    "max": 32000,
}


def _effort_to_thinking_budget(effort: str) -> int:
    word = (effort or "").strip().lower()
    if word in ("off", "none", "disabled", "0"):
        return 0
    return _EFFORT_BUDGETS.get(word, 0)


_CLAUDE_MODEL_RE = re.compile(
    r"claude-(?:(opus|sonnet|haiku|fable|mythos)-(\d+)(?:[.-](\d+))?|(\d+)(?:[.-](\d+))?-(opus|sonnet|haiku))",
    re.I,
)
_ANTHROPIC_EFFORTS = ("low", "medium", "high", "xhigh", "max")


def _claude_caps(model: Any) -> dict[str, Any]:
    """从模型名推断 Claude 的 thinking 能力。

    - adaptive（thinking.type=adaptive）自 4.6 / 5.x 世代起支持；
    - 4.7+ 与 5.x 已不接受旧式 enabled + budget_tokens（上游直接 400），
      <=4.6 仍接受 enabled（4.6 标记为弃用但可用）；
    - 无法识别（非 Claude 模型名 / 第三方别名）返回 {}，调用方保持原行为。
    """
    m = _CLAUDE_MODEL_RE.search(str(model or ""))
    if not m:
        return {}
    if m.group(1):
        family, major, minor = m.group(1).lower(), int(m.group(2)), int(m.group(3) or 0)
    else:
        family, major, minor = m.group(6).lower(), int(m.group(4)), int(m.group(5) or 0)
    if family in ("fable", "mythos"):
        adaptive = major >= 5
        legacy_enabled = not adaptive
    else:
        ver = major * 100 + minor
        adaptive = ver >= 406
        legacy_enabled = ver < 407
    return {
        "family": family,
        "major": major,
        "minor": minor,
        "adaptive": adaptive,
        "legacy_enabled": legacy_enabled,
    }


def _effort_to_anthropic_effort(effort: str) -> str:
    """OpenAI reasoning_effort → Anthropic output_config.effort（无效时返回空串）。"""
    word = (effort or "").strip().lower()
    if word == "minimal":
        return "low"
    return word if word in _ANTHROPIC_EFFORTS else ""


def _count_cache_control(obj: Any) -> int:
    """统计请求体内已有的 cache_control 断点个数（Anthropic 上限 4 个）。"""
    if isinstance(obj, dict):
        n = 1 if "cache_control" in obj else 0
        return n + sum(_count_cache_control(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(_count_cache_control(v) for v in obj)
    return 0


def _inject_anthropic_cache(out: dict[str, Any], model: Any) -> None:
    """OpenAI 方言没有缓存断点概念：翻成 Anthropic 请求时补显式断点。

    只对识别为 Claude 的模型补（其它 Anthropic 兼容模型未必接受 cache_control）；
    依次放 system 末尾、最后一个自定义工具、最后一条消息末尾（最多 3 个，留余量），
    已有断点会占用 4 个上限的名额，超出则不再补。
    """
    if not _claude_caps(model):
        return
    slots = 4 - _count_cache_control(out)
    if slots <= 0:
        return
    marker = {"type": "ephemeral"}
    sys_val = out.get("system")
    if isinstance(sys_val, str) and sys_val.strip() and slots > 0:
        out["system"] = [{"type": "text", "text": sys_val, "cache_control": dict(marker)}]
        slots -= 1
    tools = out.get("tools")
    if isinstance(tools, list) and tools and slots > 0:
        last_tool = tools[-1]
        if isinstance(last_tool, dict) and "input_schema" in last_tool and "cache_control" not in last_tool:
            out["tools"] = [*tools[:-1], {**last_tool, "cache_control": dict(marker)}]
            slots -= 1
    msgs = out.get("messages")
    if isinstance(msgs, list) and msgs and slots > 0:
        last_msg = msgs[-1]
        if isinstance(last_msg, dict):
            content = last_msg.get("content")
            if isinstance(content, str) and content.strip():
                out["messages"] = [*msgs[:-1], {
                    **last_msg,
                    "content": [{"type": "text", "text": content, "cache_control": dict(marker)}],
                }]
            elif isinstance(content, list) and content and isinstance(content[-1], dict):
                blk = content[-1]
                if blk.get("type") in ("text", "image", "document", "tool_use", "tool_result") and "cache_control" not in blk:
                    out["messages"] = [*msgs[:-1], {
                        **last_msg,
                        "content": [*content[:-1], {**blk, "cache_control": dict(marker)}],
                    }]


# Claude Code 官方订阅号池的客户端指纹：system 第一块 + metadata.user_id 格式。
_CLAUDE_CODE_SYSTEM = "You are Claude Code, Anthropic's official CLI for Claude."
_CLAUDE_UID_RE = re.compile(
    r"^user_[0-9a-f]{16,}_account_[0-9a-f-]{8,}_session_[0-9a-f-]{8,}$"
)


def ensure_claude_code_body(payload: dict[str, Any]) -> dict[str, Any]:
    """补齐 Claude Code 客户端指纹字段（system 前缀 / metadata.user_id）。

    只补缺失或不合法的字段，不覆盖已有合法值，也不改 messages/tools 等正文。
    用于只放行 Claude Code 的上游号池组（见 UpstreamKey.claude_code_relay）。
    """
    out = dict(payload)
    prefix_block: dict[str, Any] = {"type": "text", "text": _CLAUDE_CODE_SYSTEM}
    # Anthropic 最多 4 个 cache_control 断点：客户端已自带断点时不再给前缀加，
    # 否则可能凑成第 5 个被上游 400 拒绝（已有断点本身也会缓存前缀）。
    if _count_cache_control(out) == 0:
        prefix_block["cache_control"] = {"type": "ephemeral"}
    system = out.get("system")
    has_prefix = False
    if isinstance(system, str):
        has_prefix = _CLAUDE_CODE_SYSTEM in system
        if not has_prefix:
            out["system"] = [prefix_block, {"type": "text", "text": system}]
    elif isinstance(system, list):
        for block in system:
            if isinstance(block, dict) and _CLAUDE_CODE_SYSTEM in str(block.get("text") or ""):
                has_prefix = True
                break
        if not has_prefix:
            out["system"] = [prefix_block, *system]
    else:
        out["system"] = [prefix_block]

    meta = out.get("metadata")
    meta = dict(meta) if isinstance(meta, dict) else {}
    uid = str(meta.get("user_id") or "")
    if not _CLAUDE_UID_RE.match(uid):
        digest = hashlib.sha256((uid or "relayhub").encode("utf-8")).hexdigest()
        acct = f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"
        sess = f"{digest[32:40]}-{digest[40:44]}-{digest[44:48]}-{digest[48:52]}-{digest[52:64]}"
        meta["user_id"] = f"user_{digest}_account_{acct}_session_{sess}"
    out["metadata"] = meta
    return out


def to_openai_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Anthropic Messages 请求 → OpenAI Chat Completions 请求（含 tools/tool_use/tool_result 互译）。"""
    messages: list[dict[str, Any]] = []
    system_text = _anthropic_text(payload.get("system"))
    if system_text.strip():
        messages.append({"role": "system", "content": system_text})

    for message in payload.get("messages") or []:
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        content = message.get("content")
        if role == "user":
            text_parts: list[str] = []
            image_parts: list[dict[str, Any]] = []
            file_parts: list[dict[str, Any]] = []
            tool_results: list[dict[str, Any]] = []
            if isinstance(content, str):
                text_parts.append(content)
            elif isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    ptype = part.get("type")
                    if ptype == "text":
                        text_parts.append(part.get("text", ""))
                    elif ptype == "image":
                        image = _anthropic_image_to_openai(part.get("source"))
                        if image is not None:
                            image_parts.append(image)
                    elif ptype == "document":
                        # Anthropic 的 document 块（DeepSeek 文件解析同样用它）。
                        # 以前这类块被直接丢掉：用户以为传了文档，模型什么都没看到。
                        source = part.get("source") or {}
                        stype = str(source.get("type") or "")
                        if stype == "text" and str(source.get("data") or "").strip():
                            # 纯文本能无损内联，直接拼进正文
                            text_parts.append(str(source.get("data")))
                        elif stype == "base64" and str(source.get("media_type") or "") == "application/pdf":
                            # PDF：OpenAI chat 的 file part 支持 data URL；保持二进制不降级
                            file_parts.append(
                                {
                                    "type": "file",
                                    "file": {
                                        "filename": str(part.get("title") or "document.pdf"),
                                        "file_data": "data:application/pdf;base64,"
                                        + str(source.get("data") or ""),
                                    },
                                }
                            )
                        elif stype == "file":
                            # file_id 是上游 Files API 的引用，OpenAI 方言里没有对应概念。
                            # 宁可 400 说清楚，也不要让文档静默消失。
                            raise UpstreamError(
                                400,
                                "document 块带 file_id 时无法翻译为 OpenAI 方言；"
                                "请改走 Anthropic 方言，或先用 /v1/tools/ocr 取文本",
                                False,
                            )
                        else:
                            raise UpstreamError(
                                400, "不支持的 document 来源类型：" + (stype or "空"), False
                            )
                    elif ptype == "tool_result":
                        tool_results.append(part)
            # 有图/文件时 content 必须用块数组（OpenAI 多模态格式），纯文本保持字符串
            if image_parts or file_parts:
                parts: list[dict[str, Any]] = []
                if "".join(text_parts).strip():
                    parts.append({"type": "text", "text": "".join(text_parts)})
                parts.extend(image_parts)
                parts.extend(file_parts)
                messages.append({"role": "user", "content": parts})
            elif text_parts:
                messages.append({"role": "user", "content": "".join(text_parts)})
            for tr in tool_results:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tr.get("tool_use_id"),
                        "content": _tool_result_content(tr.get("content")),
                    }
                )
        elif role == "assistant":
            text_parts = []
            reasoning_parts: list[str] = []
            tool_uses: list[dict[str, Any]] = []
            if isinstance(content, str):
                text_parts.append(content)
            elif isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    ptype = part.get("type")
                    if ptype == "text":
                        text_parts.append(part.get("text", ""))
                    elif ptype == "thinking":
                        # DeepSeek 思考模式 + tools 时，历史轮次的思维链**必须回传**，
                        # 否则上游直接 400（官方文档明写）。Anthropic 用 thinking 块
                        # 承载同一内容，翻译时不能丢。
                        reasoning = part.get("thinking")
                        if isinstance(reasoning, str) and reasoning:
                            reasoning_parts.append(reasoning)
                    elif ptype == "tool_use":
                        tool_uses.append(
                            {
                                "id": part.get("id"),
                                "type": "function",
                                "function": {
                                    "name": part.get("name"),
                                    "arguments": json.dumps(
                                        part.get("input") or {}, ensure_ascii=False
                                    ),
                                },
                            }
                        )
            msg: dict[str, Any] = {"role": "assistant", "content": "".join(text_parts)}
            if reasoning_parts:
                msg["reasoning_content"] = "".join(reasoning_parts)
            if tool_uses:
                # OpenAI 要求带 tool_calls 时 content 必须是字符串（可空）
                msg["content"] = msg["content"] or ""
                msg["tool_calls"] = tool_uses
            messages.append(msg)

    out: dict[str, Any] = {"model": payload.get("model"), "messages": messages}
    atools = payload.get("tools")
    converted_tools = _anthropic_tools_to_openai(atools) if atools else []
    has_server_search = bool(atools) and any(
        isinstance(t, dict) and str(t.get("type") or "").startswith("web_search")
        for t in atools
    )
    if has_server_search:
        # Anthropic 的联网搜索是服务端工具（web_search_*），OpenAI 侧对应
        # web_search_options 开关——两个方言各自的原生搜索入口互译。
        out["web_search_options"] = payload.get("web_search_options") or {}
    elif payload.get("web_search_options") is not None:
        out["web_search_options"] = payload["web_search_options"]
    if converted_tools:
        out["tools"] = converted_tools
    choice = _tool_choice_to_openai(payload.get("tool_choice"))
    if choice is not None and out.get("tools"):
        out["tool_choice"] = choice
    if out.get("tools") and isinstance(payload.get("tool_choice"), dict) \
            and payload["tool_choice"].get("disable_parallel_tool_use"):
        out["parallel_tool_calls"] = False
    meta = payload.get("metadata")
    if isinstance(meta, dict):
        uid = str(meta.get("user_id") or "").strip()
        if uid:
            out["user"] = uid
    for source, target in (
        ("max_tokens", "max_tokens"),
        ("temperature", "temperature"),
        ("top_p", "top_p"),
        ("stop_sequences", "stop"),
    ):
        if payload.get(source) is not None:
            out[target] = payload[source]

    # ---- 推理档位：这一层以前是**静默丢弃**的 ----
    # 客户端（dsh）在 Anthropic 方言下发 thinking.budget_tokens，在 OpenAI 方言下
    # 发 reasoning_effort。上面那张白名单会把它们过滤掉，用户以为开了"深度思考"，
    # 上游收到的却是普通请求——不报错，只是钱花了、答案没变深。
    effort = payload.get("reasoning_effort")
    if isinstance(effort, str) and effort.strip():
        out["reasoning_effort"] = effort.strip().lower()
    else:
        thinking = payload.get("thinking")
        ttype = str(thinking.get("type") or "") if isinstance(thinking, dict) else ""
        oc = payload.get("output_config") if isinstance(payload.get("output_config"), dict) else {}
        oc_effort = str(oc.get("effort") or "").strip().lower()
        if ttype == "enabled":
            budget = int(thinking.get("budget_tokens") or 0)
            if budget >= 16000:
                out["reasoning_effort"] = "high"
            elif budget >= 4000:
                out["reasoning_effort"] = "medium"
            elif budget > 0:
                out["reasoning_effort"] = "low"
        elif ttype == "adaptive":
            # adaptive 思维没有固定预算：显式 effort 优先，否则按高深度处理
            out["reasoning_effort"] = oc_effort if oc_effort in ("low", "medium", "high", "xhigh", "max") else "high"
        elif oc_effort in ("minimal", "low", "medium", "high", "xhigh", "max"):
            out["reasoning_effort"] = oc_effort
    # 把 OpenAI 带进来、IR 暂存在 _extras 的参数回填（OpenAI 不认 top_k，别塞）。
    extras = payload.get("_extras") or {}
    if extras.get("response_format") and "response_format" not in out:
        out["response_format"] = extras["response_format"]
    for key in ("seed", "presence_penalty", "frequency_penalty", "n"):
        if out.get(key) is None and extras.get(key) is not None:
            out[key] = extras[key]
    return out


def _flatten_openai_content(content: Any) -> str:
    """OpenAI 的 content 可能是字符串，也可能是 [{type:text,text:...}] 块数组。"""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    pieces: list[str] = []
    for part in content:
        if not isinstance(part, dict):
            continue
        kind = part.get("type")
        if kind in (None, "text", "input_text"):
            pieces.append(str(part.get("text") or ""))
        elif kind in ("image_url", "input_image"):
            # 用户消息里的图片由 _openai_user_content_to_anthropic 走块翻译；
            # 走到这里的都是 system/assistant/tool 等纯文本语境，直接忽略图块
            # （而不是像旧版那样 400 拒绝——带图是正常用法）。
            continue
        elif kind in ("audio", "input_audio"):
            raise UpstreamError(
                400, f"本版本不支持 OpenAI 多模态块 {kind} 的翻译", retryable=False
            )
    return "".join(pieces)


def _openai_user_content_to_anthropic(content: Any) -> Any:
    """OpenAI 用户消息 content → Anthropic 形态（纯文本或 text+image 块数组）。

    图片识别（拍照上传）走这里：image_url 的 data URL 拆成 base64 source、
    http(s) URL 转 Anthropic 的 url source；纯文本消息保持字符串不变。
    """
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    blocks: list[dict[str, Any]] = []
    has_media = False
    for part in content:
        if not isinstance(part, dict):
            continue
        kind = part.get("type")
        if kind in (None, "text", "input_text"):
            text = str(part.get("text") or "")
            if text:
                blocks.append({"type": "text", "text": text})
        elif kind in ("image_url", "input_image"):
            image = _openai_image_to_anthropic(part.get("image_url") or part)
            if image is not None:
                blocks.append(image)
                has_media = True
        elif kind in ("file", "input_file"):
            doc = _openai_file_to_anthropic(part)
            if doc is not None:
                blocks.append(doc)
                has_media = True
        elif kind in ("audio", "input_audio"):
            raise UpstreamError(
                400, f"本版本不支持 OpenAI 多模态块 {kind} 的翻译", retryable=False
            )
    if not has_media:
        # 无图/文档退回纯文本（拼接顺序与旧版一致），避免无谓的块数组
        return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
    if not any(b.get("type") == "text" for b in blocks):
        blocks.insert(0, {"type": "text", "text": ""})
    return blocks


def _tool_choice_to_openai(choice: Any) -> Any:
    """Anthropic 的 tool_choice → OpenAI 的 tool_choice。

    以前这个字段**整段被丢掉**：客户端发 `{"type":"any"}`（强制调用工具），
    上游收到的请求里没有 tool_choice，模型于是回一段文本而不是调工具——
    不报错，只是 Agent 静默失效。
    """
    if choice is None:
        return None
    if isinstance(choice, str):
        return choice if choice in ("auto", "none", "required") else None
    if not isinstance(choice, dict):
        return None
    kind = str(choice.get("type") or "")
    if kind in ("auto", "none"):
        return kind
    if kind == "any":
        return "required"
    if kind == "tool":
        name = choice.get("name")
        if isinstance(name, str) and name:
            return {"type": "function", "function": {"name": name}}
    return None


def _tool_choice_to_anthropic(choice: Any) -> dict[str, Any] | None:
    """OpenAI 的 tool_choice → Anthropic 的 tool_choice（反向映射）。"""
    if choice is None:
        return None
    if isinstance(choice, str):
        return {"auto": {"type": "auto"}, "none": {"type": "none"},
                "required": {"type": "any"}}.get(choice)
    if not isinstance(choice, dict):
        return None
    kind = str(choice.get("type") or "")
    if kind in ("auto", "any", "none"):
        return {"type": kind}
    if kind == "function":
        name = (choice.get("function") or {}).get("name") or choice.get("name")
        if isinstance(name, str) and name:
            return {"type": "tool", "name": name}
    return None


def to_anthropic_request(payload: dict[str, Any]) -> dict[str, Any]:
    """OpenAI Chat Completions 请求 → Anthropic Messages 请求（含 tools/functions/tool 角色互译）。

    **为什么必须做这一步**：网关对外同时开两个口（`/v1/messages` 与
    `/v1/chat/completions`），但内部只认一种规范形态。少了这层翻译，
    「客户端说 OpenAI、上游也是 Anthropic」这条路径会把 OpenAI 的请求体原样
    怼给 `/messages`——上游要么直接报错，要么把 `messages` 里的 system 角色
    当成普通对话轮次处理。这类 bug 不报错、只是答得不对，最难查。
    """
    system_parts: list[str] = []
    messages: list[dict[str, Any]] = []
    for message in payload.get("messages") or []:
        if not isinstance(message, dict):
            continue
        role = message.get("role")
        if role in ("system", "developer"):
            # OpenAI 新方言用 developer 角色承载系统指令；Anthropic 只有顶层 system
            text = _flatten_openai_content(message.get("content"))
            if text.strip():
                system_parts.append(text)
            continue
        if role == "tool":
            # OpenAI 的 tool 角色 → Anthropic 的 tool_result 块（放在一条 user 消息里）。
            # content 可能是块数组（带 image_url / file）：与 _tool_result_content 对称，
            # 截图类工具的结果图在 OpenAI 入站这条路上也不能被摊平丢失。
            raw_content = message.get("content")
            if isinstance(raw_content, list):
                blocks: list[dict[str, Any]] = []
                for part in raw_content:
                    if not isinstance(part, dict):
                        continue
                    ptype = part.get("type")
                    if ptype == "text":
                        blocks.append({"type": "text", "text": str(part.get("text") or "")})
                    elif ptype == "image_url":
                        image = _openai_image_to_anthropic(part.get("image_url"))
                        if image is not None:
                            blocks.append(image)
                    elif ptype in ("file", "input_file"):
                        doc = _openai_file_to_anthropic(part)
                        if doc is not None:
                            blocks.append(doc)
                tool_content: Any = blocks or ""
            else:
                tool_content = _flatten_openai_content(raw_content)
            tool_block = {
                "type": "tool_result",
                "tool_use_id": message.get("tool_call_id"),
                "content": tool_content,
            }
            # 并行的多个 tool 结果在 OpenAI 里是连续多条 tool 消息；Anthropic 要求
            # 这些 tool_result 放在同一条 user 消息里（顺序保持一致）。
            if (
                messages
                and messages[-1].get("role") == "user"
                and isinstance(messages[-1].get("content"), list)
                and messages[-1]["content"]
                and all(
                    isinstance(b, dict) and b.get("type") == "tool_result"
                    for b in messages[-1]["content"]
                )
            ):
                messages[-1]["content"].append(tool_block)
            else:
                messages.append({"role": "user", "content": [tool_block]})
            continue
        if role == "assistant":
            text = _flatten_openai_content(message.get("content"))
            reasoning = message.get("reasoning_content")
            content_blocks: list[dict[str, Any]] = []
            if isinstance(reasoning, str) and reasoning:
                # 顺序不能颠倒：Anthropic 要求 thinking 块在正文之前
                content_blocks.append({"type": "thinking", "thinking": reasoning})
            if text.strip():
                content_blocks.append({"type": "text", "text": text})
            for tc in message.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                func = tc.get("function") or {}
                content_blocks.append(
                    {
                        "type": "tool_use",
                        "id": tc.get("id"),
                        "name": func.get("name"),
                        "input": _parse_arguments(func.get("arguments")),
                    }
                )
            legacy_call = message.get("function_call")
            if isinstance(legacy_call, dict) and legacy_call.get("name"):
                # 老版 OpenAI functions 协议的 function_call → tool_use
                content_blocks.append(
                    {
                        "type": "tool_use",
                        "id": f"call_{uuid.uuid4().hex[:16]}",
                        "name": legacy_call.get("name"),
                        "input": _parse_arguments(legacy_call.get("arguments")),
                    }
                )
            if content_blocks:
                # 空 assistant 消息（content 为空且无工具调用）Anthropic 不接受空 content 数组
                messages.append({"role": "assistant", "content": content_blocks})
            continue
        if role == "user":
            messages.append(
                {"role": "user", "content": _openai_user_content_to_anthropic(message.get("content"))}
            )

    out: dict[str, Any] = {
        "model": payload.get("model"),
        "messages": messages,
        # OpenAI 新客户端可能只发 max_completion_tokens（max_tokens 已废弃）
        "max_tokens": int(
            payload.get("max_tokens")
            or payload.get("max_completion_tokens")
            or DEFAULT_MAX_TOKENS
        ),
    }
    # 内部 IR 用 Anthropic 形态，但 OpenAI 带进来的这些概念 Anthropic 没有：
    # 塞进 _extras 随请求走，出站时各协议按自己能表达的部分取用。
    extras: dict[str, Any] = {}
    if payload.get("response_format") is not None:
        extras["response_format"] = payload["response_format"]
    for key in ("seed", "top_k", "presence_penalty", "frequency_penalty", "n"):
        if payload.get(key) is not None:
            extras[key] = payload[key]
    if extras:
        out["_extras"] = extras

    if system_parts:
        # Anthropic 的 system 是顶层字段，不是一条消息。
        out["system"] = "\n\n".join(system_parts)
    otools = payload.get("tools")
    if otools:
        out["tools"] = _openai_functions_to_anthropic(otools)
    ofunctions = payload.get("functions")
    if ofunctions:
        out.setdefault("tools", []).extend(_openai_functions_to_anthropic(ofunctions))
    choice = _tool_choice_to_anthropic(payload.get("tool_choice"))
    if out.get("tools"):
        if payload.get("parallel_tool_calls") is False:
            # OpenAI 的 parallel_tool_calls=false ↔ Anthropic 的 disable_parallel_tool_use
            if not isinstance(choice, dict):
                choice = {"type": "auto"}
            choice["disable_parallel_tool_use"] = True
        if choice is not None:
            out["tool_choice"] = choice
    # OpenAI 的联网搜索开关 → Anthropic 的 web_search 服务端工具（原生搜索入口互译）。
    if payload.get("web_search_options") is not None:
        opts = payload["web_search_options"] if isinstance(payload["web_search_options"], dict) else {}
        out.setdefault("tools", []).append(
            {
                "type": "web_search_20250305",
                "name": "web_search",
                "max_uses": int(opts.get("max_uses") or 3),
            }
        )
    for source, target in (("temperature", "temperature"), ("top_p", "top_p"), ("top_k", "top_k")):
        if payload.get(source) is not None:
            out[target] = payload[source]
    # OpenAI 的 user → Anthropic metadata.user_id（用于滥用追踪/缓存键，不参与计费）
    meta_user = ""
    if isinstance(payload.get("user"), str):
        meta_user = payload["user"].strip()
    elif isinstance(payload.get("metadata"), dict):
        meta_user = str(payload["metadata"].get("user_id") or "").strip()
    if meta_user:
        out["metadata"] = {"user_id": meta_user[:256]}
    stop = payload.get("stop")
    if stop:
        out["stop_sequences"] = [stop] if isinstance(stop, str) else list(stop)
    # 推理档位：OpenAI 方言的 reasoning_effort 原样进 IR（给 OpenAI 上游用），
    # 同时翻成 Anthropic 原生 thinking.budget_tokens（给 Anthropic 上游用；
    # 出站前 _anthropic_outbound 会去掉 reasoning_effort 原文）。
    effort = payload.get("reasoning_effort")
    caps = _claude_caps(out.get("model"))
    if isinstance(effort, str) and effort.strip():
        effort = effort.strip().lower()
        out["reasoning_effort"] = effort
        budget = _effort_to_thinking_budget(effort)
        max_tokens = int(out.get("max_tokens") or 0)
        if caps.get("adaptive"):
            # 4.6+ / 5.x：adaptive + output_config.effort；旧式 enabled+budget_tokens
            # 在 4.7+ / 5.x 上会被上游 400 拒绝。
            if budget:
                out["thinking"] = {"type": "adaptive"}
                level = _effort_to_anthropic_effort(effort)
                if level:
                    oc = out.get("output_config") if isinstance(out.get("output_config"), dict) else {}
                    oc = dict(oc)
                    oc["effort"] = level
                    out["output_config"] = oc
        elif budget and max_tokens >= 2048:
            # Anthropic 约束：1024 <= budget_tokens < max_tokens；给正文留至少 1024 token，
            # 否则 max_tokens=4096 + high 会把预算全给思考、正文被截断。
            budget = min(budget, max_tokens - 1024)
            if budget >= 1024:
                out["thinking"] = {"type": "enabled", "budget_tokens": budget}
    # 客户端经 OpenAI 兼容层显式传了 Anthropic 原生字段（extra_body 之类）时原样保留，
    # 例如 thinking={"type":"adaptive","display":"summarized"} + output_config。
    explicit_thinking = payload.get("thinking")
    if isinstance(explicit_thinking, dict) and str(explicit_thinking.get("type")) in ("adaptive", "enabled", "disabled"):
        out["thinking"] = dict(explicit_thinking)
    if isinstance(payload.get("output_config"), dict):
        oc = out.get("output_config") if isinstance(out.get("output_config"), dict) else {}
        out["output_config"] = {**dict(payload["output_config"]), **oc}
    # OpenAI 客户端没有缓存断点概念：翻译成 Claude 请求时补显式缓存断点，否则永远不会有缓存命中。
    _inject_anthropic_cache(out, out.get("model"))
    return out


def to_anthropic_message(data: dict[str, Any], model: str) -> tuple[dict[str, Any], int, int]:
    """OpenAI Chat Completions 响应 → Anthropic Messages 响应（含 tool_calls → tool_use 互译）。"""
    choices = data.get("choices") or []
    choice = choices[0] if isinstance(choices, list) and choices else {}
    raw_message = choice.get("message") or {}
    text = _flatten_openai_content(raw_message.get("content"))
    content_blocks: list[dict[str, Any]] = []
    reasoning = raw_message.get("reasoning_content")
    if isinstance(reasoning, str) and reasoning:
        # 思维链必须原样带回客户端：Anthropic 方言用 thinking 块承载，
        # 而 DeepSeek 的思考模式 + tools 又要求它出现在后续历史里，
        # 丢掉就等于下一轮 400。
        content_blocks.append({"type": "thinking", "thinking": reasoning})
    if text.strip():
        content_blocks.append({"type": "text", "text": text})
    for tc in raw_message.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        func = tc.get("function") or {}
        content_blocks.append(
            {
                "type": "tool_use",
                "id": tc.get("id"),
                "name": func.get("name"),
                "input": _parse_arguments(func.get("arguments")),
            }
        )
    if not content_blocks:
        content_blocks.append({"type": "text", "text": ""})
    usage = data.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    tokens_out = int(usage.get("completion_tokens") or 0)
    cache_read, cache_creation = cache_from_usage(usage)
    # IR 统一用 Anthropic 原生口径：input_tokens 只算未命中缓存的输入，
    # 缓存读/写各自独立成字段（OpenAI 的 prompt_tokens 含 cached，需要扣掉）。
    fresh_in = max(0, prompt_tokens - cache_read - cache_creation)
    ir_usage: dict[str, int] = {"input_tokens": fresh_in, "output_tokens": tokens_out}
    if cache_read:
        ir_usage["cache_read_input_tokens"] = cache_read
    if cache_creation:
        ir_usage["cache_creation_input_tokens"] = cache_creation
    message = {
        "id": f"msg_{uuid.uuid4().hex[:24]}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content_blocks,
        "stop_reason": _FINISH_REASON_MAP.get(str(choice.get("finish_reason")), "end_turn"),
        "stop_sequence": None,
        "usage": ir_usage,
    }
    return message, fresh_in, tokens_out




# ---------------------------------------------------------------- 非流式


def call_once(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float = 120.0,
    trace_headers: dict[str, str] | None = None,
    wanted_protocol: str = "",
) -> UpstreamReply:
    dialect = outbound_protocol(key, str(payload.get("model") or ""), wanted_protocol)
    if dialect == PROTOCOL_GEMINI_API:
        try:
            message, tokens_in, tokens_out = gemini_api.call(key, payload, timeout)
        except gemini_api.GeminiApiError as exc:
            raise UpstreamError(exc.status, exc.detail, _retryable(exc.status)) from exc
        return UpstreamReply(message=message, tokens_in=tokens_in, tokens_out=tokens_out)
    payload = strip_private(payload)
    anthropic_side = dialect == PROTOCOL_ANTHROPIC
    path = "/messages" if anthropic_side else "/chat/completions"
    connection, url = _open(key, path, timeout)
    try:
        if anthropic_side:
            outbound = _anthropic_outbound({**payload, "stream": False})
            if getattr(key, "claude_code_relay", False):
                outbound = ensure_claude_code_body(outbound)
        else:
            outbound = {**to_openai_request(payload), "stream": False}
        body = json.dumps(outbound, ensure_ascii=False).encode("utf-8")
        headers = _auth_headers(
            key, accept_sse=False, trace_headers=trace_headers, protocol=dialect
        )
        headers["Content-Length"] = str(len(body))
        connection.request("POST", url, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise UpstreamError(
                response.status,
                _read_error(response),
                _retryable(response.status),
                _retry_after(response),
            )
        raw = response.read()
    except (OSError, ssl.SSLError) as exc:
        connpool.mark_dead(connection)
        raise UpstreamError(0, f"连接上游失败：{exc}", retryable=True) from exc
    except UpstreamError:
        # 非 200：响应体已读，连接本身没坏，归还池
        connpool.release(connection, reusable=True)
        raise
    connpool.release(connection, reusable=True)

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError(0, f"上游返回的不是合法 JSON：{exc}", retryable=True) from exc

    if anthropic_side:
        usage = data.get("usage") or {}
        _trace_usage(usage, "json")
        cache_read, cache_creation = cache_from_usage(usage)
        return UpstreamReply(
            message=data,
            tokens_in=int(usage.get("input_tokens") or 0),
            tokens_out=int(usage.get("output_tokens") or 0),
            cache_read=cache_read,
            cache_creation=cache_creation,
        )
    message, tokens_in, tokens_out = to_anthropic_message(data, str(payload.get("model") or ""))
    _trace_usage(data.get("usage") or {}, "json")
    cache_read, cache_creation = cache_from_usage(data.get("usage") or {})
    return UpstreamReply(
        message=message,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cache_read=cache_read,
        cache_creation=cache_creation,
    )


def call_images(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float = 180.0,
    trace_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """调用上游 /v1/images/generations（OpenAI Images API，原样转发）。

    图像模型按次计费，没有 token usage；只负责把请求送上去并返回上游 JSON。
    非 200 抛 UpstreamError（与 chat 同语义，便于上层统一转错误码）。
    """
    payload = strip_private(payload)
    outbound = dict(payload)
    mapping = getattr(key, "model_mapping", {}) or {}
    model = str(outbound.get("model") or "")
    if model and model in mapping:
        outbound["model"] = mapping[model]
    connection, url = _open(key, "/images/generations", timeout)
    try:
        body = json.dumps(outbound, ensure_ascii=False).encode("utf-8")
        headers = _auth_headers(
            key, accept_sse=False, trace_headers=trace_headers,
            protocol=PROTOCOL_OPENAI_CHAT,
        )
        headers["Content-Length"] = str(len(body))
        connection.request("POST", url, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise UpstreamError(
                response.status,
                _read_error(response),
                _retryable(response.status),
                _retry_after(response),
            )
        raw = response.read()
    except (OSError, ssl.SSLError) as exc:
        connpool.mark_dead(connection)
        raise UpstreamError(0, f"连接上游失败：{exc}", retryable=True) from exc
    except UpstreamError:
        connpool.release(connection, reusable=True)
        raise
    connpool.release(connection, reusable=True)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError(0, f"上游返回的不是合法 JSON：{exc}", retryable=True) from exc
    if not isinstance(data, dict):
        raise UpstreamError(0, "上游返回的图像结果格式异常", retryable=True)
    return data


def call_embeddings(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float = 120.0,
    trace_headers: dict[str, str] | None = None,
) -> tuple[dict[str, Any], int]:
    """调用上游的 /v1/embeddings（OpenAI 协议）。

    中文：embeddings 只有 OpenAI 协议形态（Anthropic 没有此 API），所以
    Anthropic 协议的渠道在路由层就会被跳过。返回 (上游 JSON, tokens_in)；
    tokens_in 取 usage.prompt_tokens（缺失时按 total_tokens / 文本长度估算）。

    English: embeddings only exists in the OpenAI dialect (Anthropic has no
    such API), so Anthropic-protocol channels are skipped at the router
    level. Returns (upstream JSON, tokens_in).
    """
    connection, url = _open(key, "/embeddings", timeout)
    try:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = _auth_headers(key, accept_sse=False, trace_headers=trace_headers)
        headers["Content-Length"] = str(len(body))
        connection.request("POST", url, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise UpstreamError(
                response.status,
                _read_error(response),
                _retryable(response.status),
                _retry_after(response),
            )
        raw = response.read()
    except (OSError, ssl.SSLError) as exc:
        connpool.mark_dead(connection)
        raise UpstreamError(0, f"连接上游失败：{exc}", retryable=True) from exc
    except UpstreamError:
        connpool.release(connection, reusable=True)
        raise
    connpool.release(connection, reusable=True)

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamError(0, f"上游返回的不是合法 JSON：{exc}", retryable=True) from exc

    usage = data.get("usage") or {}
    tokens_in = int(usage.get("prompt_tokens") or usage.get("total_tokens") or 0)
    if not tokens_in:
        inp = payload.get("input")
        chars = len(inp) if isinstance(inp, str) else sum(
            len(x) for x in inp if isinstance(x, str)
        ) if isinstance(inp, list) else 1
        tokens_in = max(1, chars // 4)
    return data, tokens_in


# ---------------------------------------------------------------- 流式


def stream_events(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float = 300.0,
    on_usage: Callable[[int, int], None] | None = None,
    trace_headers: dict[str, str] | None = None,
    wanted_protocol: str = "",
) -> Iterator[tuple[str, dict[str, Any]]]:
    payload = strip_private(payload)
    """产出 Anthropic 形态的 (event, payload) 序列。

    上游是 anthropic 协议时原样透传；是 openai 协议时边收边翻译。
    连不上 / 非 200 会在第一次 next() 时抛出，因此调用方可以先 peek 再决定是否放弃这个 Key。
    """
    dialect = outbound_protocol(key, str(payload.get("model") or ""), wanted_protocol)
    if dialect == PROTOCOL_GEMINI_API:
        yield from gemini_api.stream(key, payload, timeout, on_usage)
    elif dialect == PROTOCOL_ANTHROPIC:
        yield from _stream_anthropic(key, payload, timeout, on_usage, trace_headers)
    else:
        yield from _stream_openai_as_anthropic(key, payload, timeout, on_usage, trace_headers)


def _stream_anthropic(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float,
    on_usage: Callable[[int, int], None] | None,
    trace_headers: dict[str, str] | None = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    connection, url = _open(key, "/messages", timeout)
    tokens_in = tokens_out = 0
    cache_read = cache_creation = 0
    try:
        outbound = _anthropic_outbound({**payload, "stream": True})
        if getattr(key, "claude_code_relay", False):
            outbound = ensure_claude_code_body(outbound)
        body = json.dumps(outbound, ensure_ascii=False).encode("utf-8")
        headers = _auth_headers(
            key, accept_sse=True, trace_headers=trace_headers, protocol=PROTOCOL_ANTHROPIC
        )
        headers["Content-Length"] = str(len(body))
        connection.request("POST", url, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise UpstreamError(
                response.status,
                _read_error(response),
                _retryable(response.status),
                _retry_after(response),
            )

        current_event: str | None = None
        data_lines: list[str] = []
        for raw in _iter_lines(response):
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line:
                if data_lines:
                    text = "\n".join(data_lines)
                    try:
                        parsed = json.loads(text)
                    except json.JSONDecodeError:
                        parsed = {"type": current_event or "message", "raw": text}
                    name = current_event or str(parsed.get("type", "message"))
                    usage = parsed.get("usage") or {}
                    if name == "message_start":
                        # Anthropic 的 message_start 把 usage 嵌在 message 里，
                        # 顶层 usage 只出现在 message_delta。读错位置的话
                        # tokens_in 永远是 0——不报错，只是账悄悄记少。
                        start_usage = (parsed.get("message") or {}).get("usage") or usage
                        tokens_in = int(start_usage.get("input_tokens") or 0)
                        tokens_out = int(start_usage.get("output_tokens") or 0)
                        _trace_usage(start_usage, "stream-native")
                        cache_read, cache_creation = cache_from_usage(start_usage)
                    elif name == "message_delta":
                        tokens_out = max(tokens_out, int(usage.get("output_tokens") or 0))
                        if usage:
                            _trace_usage(usage, "stream-native")
                            _cr, _cc = cache_from_usage(usage)
                            if _cr or _cc:
                                cache_read, cache_creation = _cr, _cc
                    yield (name, parsed)
                current_event, data_lines = None, []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                current_event = line[len("event:") :].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:") :].lstrip())

        # 上游若在最后一个事件后没补空行，这里补发，避免丢掉收尾事件
        if data_lines:
            text = "\n".join(data_lines)
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = {"type": current_event or "message", "raw": text}
            yield (current_event or str(parsed.get("type", "message")), parsed)
    except (OSError, ssl.SSLError) as exc:
        connpool.mark_dead(connection)
        raise UpstreamError(0, f"连接上游失败：{exc}", retryable=True) from exc
    except UpstreamError:
        # 流式出错时响应体通常只读了一半，连接**不能复用**——否则下一条请求
        # 会撞 `CannotSendRequest: Request-sent`（线上 500 的真身）。宁可丢一条连接。
        connpool.mark_dead(connection)
        raise
    except BaseException:
        # 客户端断开 / 生成器被 close（GeneratorExit）：同样不能复用。
        # 不接这一层的话，半读的连接既不复用也不关闭，等于泄漏一个 socket。
        connpool.mark_dead(connection)
        raise
    # 流式连接**不复用**：SSE 遇到 [DONE] 就 break，HTTP 分块体没读完，
    # 此时 __state 已是 Idle 但 response 未关闭，回池必被下一条请求撞
    # `ResponseNotReady: Request-sent`。流式本身耗时长，复用省下的握手
    # 占比极小，不值得冒这个风险。
    connpool.mark_dead(connection)
    if on_usage:
        try:
            on_usage(tokens_in, tokens_out, cache_read, cache_creation, tool_usage_from_usage(usage))
        except TypeError:
            on_usage(tokens_in, tokens_out, cache_read, cache_creation)


def _stream_openai_as_anthropic(
    key: UpstreamKey,
    payload: dict[str, Any],
    timeout: float,
    on_usage: Callable[[int, int], None] | None,
    trace_headers: dict[str, str] | None = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    model = str(payload.get("model") or "")
    connection, url = _open(key, "/chat/completions", timeout)
    tokens_in = tokens_out = 0
    cache_read = cache_creation = 0
    try:
        outbound = to_openai_request(payload)
        # 只有带上 include_usage 上游才会在流尾给 usage，拿不到就记 0，不瞎估。
        outbound["stream"] = True
        outbound["stream_options"] = {"include_usage": True}
        body = json.dumps(outbound, ensure_ascii=False).encode("utf-8")
        headers = _auth_headers(
            key, accept_sse=True, trace_headers=trace_headers, protocol=PROTOCOL_OPENAI_CHAT
        )
        headers["Content-Length"] = str(len(body))
        connection.request("POST", url, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise UpstreamError(
                response.status,
                _read_error(response),
                _retryable(response.status),
                _retry_after(response),
            )

        yield (
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": f"msg_{uuid.uuid4().hex[:24]}",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 0, "output_tokens": 0},
                },
            },
        )

        text_opened = False
        text_closed = False
        # 块索引要动态分配：thinking 若出现必占 0，文本顺延到 1，工具块再往后。
        # 写死「文本=0、工具=idx+1」在有思维链时会撞索引，客户端拼出乱序内容。
        thinking_opened = False
        thinking_closed = False
        text_index = 0
        tool_base = 1
        # OpenAI 把 tool_calls 切成带 index 标记的碎片流过来；这里按 index 聚合。
        # 每个 OpenAI tool_call 对应一个 Anthropic content 块，块索引 = index + 1（文本占 0）。
        tools: dict[int, dict[str, Any]] = {}
        finish_reason = "stop"
        for raw in _iter_lines(response):
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line or not line.startswith("data:"):
                continue
            data = line[len("data:") :].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            usage = chunk.get("usage") or {}
            if usage:
                _trace_usage(usage, "stream")
                tokens_in = int(usage.get("prompt_tokens") or tokens_in)
                tokens_out = int(usage.get("completion_tokens") or tokens_out)
                cache_read, cache_creation = cache_from_usage(usage)
            for choice in chunk.get("choices") or []:
                delta = choice.get("delta") or {}
                thought = delta.get("reasoning_content")
                if isinstance(thought, str) and thought:
                    if not thinking_opened:
                        thinking_opened = True
                        text_index = 1
                        tool_base = 2
                        yield (
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": 0,
                                "content_block": {"type": "thinking", "thinking": ""},
                            },
                        )
                    yield (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "thinking_delta", "thinking": thought},
                        },
                    )
                piece = delta.get("content")
                if isinstance(piece, str) and piece:
                    if not text_opened:
                        # Anthropic 的内容块必须顺序开闭：先收尾 thinking 块，
                        # 再开文本块（否则 block 0 未 stop 就开 block 1）。
                        if thinking_opened and not thinking_closed:
                            thinking_closed = True
                            yield (
                                "content_block_stop",
                                {"type": "content_block_stop", "index": 0},
                            )
                        text_opened = True
                        yield (
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": text_index,
                                "content_block": {"type": "text", "text": ""},
                            },
                        )
                    yield (
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": text_index,
                            "delta": {"type": "text_delta", "text": piece},
                        },
                    )
                for tc in delta.get("tool_calls") or []:
                    if not isinstance(tc, dict):
                        continue
                    idx = tc.get("index")
                    if not isinstance(idx, int):
                        idx = 0
                    entry = tools.setdefault(idx, {"id": None, "name": None, "opened": False,
                                                  "block": 0})
                    func = tc.get("function") or {}
                    if tc.get("id") or func.get("id"):
                        entry["id"] = tc.get("id") or func.get("id")
                    if func.get("name"):
                        entry["name"] = func.get("name")
                    argument = func.get("arguments")
                    if argument:
                        argument = str(argument)
                    if not entry["opened"]:
                        entry["opened"] = True
                        entry["block"] = tool_base + idx
                        # 开工具块之前先把还开着的 thinking / text 收尾
                        if thinking_opened and not thinking_closed:
                            thinking_closed = True
                            yield (
                                "content_block_stop",
                                {"type": "content_block_stop", "index": 0},
                            )
                        if text_opened and not text_closed:
                            text_closed = True
                            yield (
                                "content_block_stop",
                                {"type": "content_block_stop", "index": text_index},
                            )
                        yield (
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": entry["block"],
                                "content_block": {
                                    "type": "tool_use",
                                    "id": entry["id"],
                                    "name": entry["name"],
                                    "input": {},
                                },
                            },
                        )
                        if argument:
                            yield (
                                "content_block_delta",
                                {
                                    "type": "content_block_delta",
                                    "index": entry["block"],
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": argument,
                                    },
                                },
                            )
                    elif argument:
                        yield (
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": entry.get("block", idx + 1),
                                "delta": {
                                    "type": "input_json_delta",
                                    "partial_json": argument,
                                },
                            },
                        )
                if choice.get("finish_reason"):
                    finish_reason = str(choice["finish_reason"])

        if thinking_opened and not thinking_closed:
            thinking_closed = True
            yield ("content_block_stop", {"type": "content_block_stop", "index": 0})
        if text_opened and not text_closed:
            text_closed = True
            yield ("content_block_stop", {"type": "content_block_stop", "index": text_index})
        for idx in sorted(tools):
            if tools[idx]["opened"]:
                yield ("content_block_stop",
                       {"type": "content_block_stop", "index": tools[idx].get("block", idx + 1)})
        if not text_opened and not any(t["opened"] for t in tools.values()):
            # 兜底：上游偶尔回一个空响应；补一个空文本块避免 content 为空被客户端拒。
            yield (
                "content_block_start",
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            )
            yield ("content_block_stop", {"type": "content_block_stop", "index": 0})
        fresh_in = max(0, tokens_in - cache_read - cache_creation)
        delta_usage: dict[str, int] = {"input_tokens": fresh_in, "output_tokens": tokens_out}
        if cache_read:
            delta_usage["cache_read_input_tokens"] = cache_read
        if cache_creation:
            delta_usage["cache_creation_input_tokens"] = cache_creation
        yield (
            "message_delta",
            {
                "type": "message_delta",
                "delta": {
                    "stop_reason": _FINISH_REASON_MAP.get(finish_reason, "end_turn"),
                    "stop_sequence": None,
                },
                # 关键：把 input_tokens 一并带上（Anthropic 原生口径：只含未命中缓存的输入）。
                # OpenAI 兼容上游的 usage 只在**流尾**那个 chunk 里给，message_start 早已发出。
                "usage": delta_usage,
            },
        )
        yield ("message_stop", {"type": "message_stop"})
    except (OSError, ssl.SSLError) as exc:
        connpool.mark_dead(connection)
        raise UpstreamError(0, f"连接上游失败：{exc}", retryable=True) from exc
    except UpstreamError:
        # 流式出错时响应体通常只读了一半，连接**不能复用**——否则下一条请求
        # 会撞 `CannotSendRequest: Request-sent`（线上 500 的真身）。宁可丢一条连接。
        connpool.mark_dead(connection)
        raise
    except BaseException:
        # 客户端断开 / 生成器被 close（GeneratorExit）：同样不能复用。
        # 不接这一层的话，半读的连接既不复用也不关闭，等于泄漏一个 socket。
        connpool.mark_dead(connection)
        raise
    # 流式连接**不复用**：SSE 遇到 [DONE] 就 break，HTTP 分块体没读完，
    # 此时 __state 已是 Idle 但 response 未关闭，回池必被下一条请求撞
    # `ResponseNotReady: Request-sent`。流式本身耗时长，复用省下的握手
    # 占比极小，不值得冒这个风险。
    connpool.mark_dead(connection)
    if on_usage:
        fresh_in = max(0, tokens_in - cache_read - cache_creation)
        try:
            on_usage(fresh_in, tokens_out, cache_read, cache_creation, (0, 0, 0))
        except TypeError:
            on_usage(fresh_in, tokens_out, cache_read, cache_creation)


def peek_first(events: Iterator[tuple[str, dict[str, Any]]]) -> tuple[tuple[str, dict[str, Any]], Iterator[tuple[str, dict[str, Any]]]]:
    """取出第一个事件用于「先探再决定放弃哪个 Key」，再把剩余事件接回迭代器。

    流式中途出错无法再切换渠道，所以能切换的唯一时机就是这里。
    """
    first = next(events)

    def rest() -> Iterator[tuple[str, dict[str, Any]]]:
        yield first
        yield from events

    return first, rest()
