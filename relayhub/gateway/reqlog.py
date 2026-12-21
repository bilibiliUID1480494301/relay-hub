"""请求明细：一次推理请求一行（JSONL），只记元数据，永不记对话内容。

「用量统计」和「请求记录」是两回事，都需要：
  * 号池/令牌文件里的累计数（requests/ok/tokens）——回答「用了多少」；
  * 本文件的一行行明细——回答「什么时候、谁、用的哪个模型、哪个渠道、
    成没成、多快」。排查「昨晚谁在刷 deepseek」这类问题只能靠明细。

按天轮转：实际落盘文件是 `<stem>.<YYYYMMDD>.jsonl`（path 参数是基准名），
单天一个文件，不再无限膨胀；tail/summarize 自动聚合所有天的文件。

隐私边界（刻意的）：不落 prompt/completion 文本，只落其规模与元数据。
中转站能看到内容是事实，但日志文件是最容易被随手翻/随手拷的东西，
把内容写进去等于把所有用户的对话明文摊在磁盘上。

写失败不炸请求路径（与 audit 同纪律）：宁可丢一行日志打 stderr，不 500。
"""

from __future__ import annotations

import threading
import os
import atexit
import json

from .atomicio import ensure_private
import sys
import time
from pathlib import Path
from typing import Any


def _daily_path(path: Path, ts: float) -> Path:
    """按天切分的实际落盘路径：<stem>.<YYYYMMDD>.jsonl。"""
    stamp = time.strftime("%Y%m%d", time.localtime(ts))
    return path.with_name(f"{path.stem}.{stamp}{path.suffix}")


# 日志保留天数（0 = 永久保留 / keep forever）。serve 启动时经 set_retention 注入。
_RETENTION_DAYS = 0
_last_prune = 0.0


def set_retention(days: int) -> None:
    """设置保留天数 / set log retention in days (0 = keep forever)."""
    global _RETENTION_DAYS, _last_prune
    _RETENTION_DAYS = max(0, int(days))
    # 改保留期是管理员的明确动作，应当**下一次写入就生效**，而不是等最长
    # 一小时的节流窗口过去。重置节流戳顺带消除了一个测试顺序依赖：
    # 前一个用例刚 prune 过，本用例的 record 就会被节流挡掉、断言失败。
    _last_prune = 0.0


def _prune_old(path: Path, now: float) -> None:
    """删除超过保留天数的按日明细文件（每小时至多跑一次）。"""
    global _last_prune
    # 节流：0 <= 间隔 < 3600 才跳过。写成 `0 <=` 而不是裸比较，是为了让
    # 墙钟回拨（NTP 校正/手动改时间）导致的负间隔仍然触发清理，
    # 而不是一路 `now - _last_prune < 3600` 把自己锁死到时钟追上为止。
    if _RETENTION_DAYS <= 0 or 0 <= now - _last_prune < 3600:
        return
    _last_prune = now
    cutoff = time.strftime("%Y%m%d", time.localtime(now - _RETENTION_DAYS * 86400))
    for f in _all_files(path):
        stamp = f.stem.rsplit(".", 1)[-1]
        if stamp.isdigit() and stamp < cutoff:
            try:
                f.unlink()
            except OSError:
                pass


def _all_files(path: Path) -> list[Path]:
    """所有按天切分的明细文件，按文件名（即日期）正序。"""
    parent = Path(path).parent
    if not parent.is_dir():
        return []
    return sorted(parent.glob(f"{Path(path).stem}.*{Path(path).suffix}"))


# 常驻句柄：每请求 open+write+chmod 是三条 syscall，实测关掉日志能快 11%。
# 改成「一个文件一个句柄 + 每 32 行 flush」；崩溃最多丢 32 行明细（计费以
# tokens.json/号池为准，明细丢失只影响排障，不影响扣费）。
_ENSURED_DIRS: set[str] = set()
_HANDLES: dict[str, list] = {}
_HANDLE_LOCK = threading.Lock()
_HANDLE_MAX = 8          # 跨天会新开文件，保留最近几个即可
FLUSH_EVERY = 32


def _write_line(daily: Path, line: str) -> None:
    key = str(daily)
    with _HANDLE_LOCK:
        slot = _HANDLES.get(key)
        if slot is None:
            handle = open(daily, "a", encoding="utf-8")  # noqa: SIM115
            ensure_private(daily)
            slot = [handle, 0]
            _HANDLES[key] = slot
            if len(_HANDLES) > _HANDLE_MAX:
                oldest = next(iter(_HANDLES))
                if oldest != key:
                    try:
                        _HANDLES.pop(oldest)[0].close()
                    except OSError:
                        pass
        slot[0].write(line)
        slot[1] += 1
        if slot[1] >= FLUSH_EVERY:
            slot[0].flush()
            slot[1] = 0


def _ensure_dir(parent: Path) -> None:
    """目录只确认一次。

    这条曾是每请求一次 `mkdir(parents=True, exist_ok=True)`：Windows 上实测
    **242 µs/次**（多次 stat + 可能触发杀软扫描），比整条 JSON 序列化贵 160 倍。
    """
    key = str(parent)
    if key in _ENSURED_DIRS:
        return
    parent.mkdir(parents=True, exist_ok=True)
    _ENSURED_DIRS.add(key)


def flush_all() -> None:
    """把缓冲刷到磁盘。读日志（管理面、tail）之前必须调用，否则看不到最近的行。"""
    with _HANDLE_LOCK:
        for slot in _HANDLES.values():
            try:
                slot[0].flush()
                slot[1] = 0
            except OSError:
                pass


def close_all() -> None:
    with _HANDLE_LOCK:
        for slot in _HANDLES.values():
            try:
                slot[0].flush()
                slot[0].close()
            except OSError:
                pass
        _HANDLES.clear()




def record(
    path: Path,
    *,
    ts: float | None = None,
    token: str = "-",
    # 令牌所属的平台账号用户名：令牌名允许跨用户重名，日志要能直接按人看。
    user: str = "",
    dialect: str = "",
    model: str = "",
    channel: str = "",
    ok: bool,
    stream: bool = False,
    status: int = 0,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cache_read: int = 0,
    cache_creation: int = 0,
    cost: int = 0,
    upstream_cost: int = 0,
    cost_yuan_str: str = "",
    upstream_cost_yuan_str: str = "",
    request_id: str = "",
    ip: str = "",
    # 客户端身份（协议解出 / body 块兜底）。元数据，仍不含内容；
    # 缺省不写键——老日志行和新日志行保持同构。
    ident_user: str = "",
    ident_ver: str = "",
    ident_dev: str = "",
    ident_did: str = "",
    ident_src: str = "",
    latency_ms: float = 0.0,
    reason: str = "",
    # 服务端工具计费次数：只观测，不参与计价。全 0 时不写键，老日志行仍同构。
    tool_search: int = 0,
    tool_fetch: int = 0,
    tool_image: int = 0,
    # 客户端提前断开（自己超时/取消）：既不是上游失败也不是网关错误。
    # 单独打标记，聚合时不计入 failed（否则错误率被客户端行为带偏）。
    cancelled: bool = False,
) -> None:
    """追加一条请求明细。reason 用于失败时的简短归因（不含请求体）。"""
    ts = ts if ts is not None else time.time()
    _prune_old(path, ts)
    entry = {
        "ts": round(ts, 3),
        "token": token,
        "dialect": dialect,
        "model": model,
        "channel": channel,
        "ok": bool(ok),
        "stream": bool(stream),
        "status": int(status),
        "tokens_in": int(tokens_in),
        "tokens_out": int(tokens_out),
        "latency_ms": round(float(latency_ms), 1),
    }
    if user:
        entry["user"] = str(user)
    if request_id:
        entry["req_id"] = request_id
    if ip:
        entry["ip"] = ip  # 调用方 IP：公网模式的审计与滥用追溯需要（仍是元数据，不含内容）
    # 客户端身份：日志页 / 用户管理按「谁、哪台设备」追得下去（解出后传入）
    for key, value in (
        ("ident_user", ident_user),
        ("ident_ver", ident_ver),
        ("ident_dev", ident_dev),
        ("ident_did", ident_did),
        ("ident_src", ident_src),
    ):
        if value:
            entry[key] = value
    if cache_read or cache_creation:
        entry["cache_read"] = int(cache_read)
        entry["cache_creation"] = int(cache_creation)
    if cost:
        entry["cost"] = int(cost)  # 用户面板计费扣点（-1 = 扣费时余额已尽）
    if upstream_cost:
        entry["upstream_cost"] = int(upstream_cost)
    # 金额原值：固定 9 位小数字符串，逐笔对账用（JSON 浮点会吃掉尾零）
    if cost_yuan_str:
        entry["cost_yuan"] = round(float(cost_yuan_str), 9)
        entry["cost_yuan_str"] = cost_yuan_str
    if upstream_cost_yuan_str:
        entry["upstream_cost_yuan"] = round(float(upstream_cost_yuan_str), 9)
        entry["upstream_cost_yuan_str"] = upstream_cost_yuan_str
    if reason:
        entry["reason"] = str(reason)[:120]
    if tool_search or tool_fetch or tool_image:
        entry["tool_search"] = int(tool_search)
        entry["tool_fetch"] = int(tool_fetch)
        entry["tool_image"] = int(tool_image)
    if cancelled:
        entry["cancelled"] = True
    try:
        daily = _daily_path(Path(path), ts)
        _ensure_dir(daily.parent)
        _write_line(daily, json.dumps(entry, ensure_ascii=False) + chr(10))
    except OSError as exc:
        print(f"警告：请求明细写入失败（{exc}）", file=sys.stderr)


def tail(path: Path, limit: int = 200) -> list[dict[str, Any]]:
    """按时间正序读最后 limit 条（聚合所有按天文件）；坏行跳过。"""
    flush_all()
    lines: list[str] = []
    for file in _all_files(Path(path)):
        try:
            lines.extend(file.read_text(encoding="utf-8").splitlines())
        except OSError:
            continue
    out: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            out.append(parsed)
    return out


def summarize(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """把明细聚合成用量视图：总量 + 按令牌/模型/渠道/日。"""

    def _bucket(key: str) -> dict[str, dict[str, int]]:
        buckets: dict[str, dict[str, int]] = {}

        def bump(name: str, e: dict[str, Any]) -> None:
            slot = buckets.setdefault(str(name), {"requests": 0, "ok": 0, "failed": 0, "cancelled": 0, "tokens_in": 0, "tokens_out": 0, "cache_read": 0, "cost": 0, "upstream_cost": 0})
            slot["requests"] += 1
            if e.get("ok"):
                slot["ok"] += 1
            elif e.get("cancelled"):
                slot["cancelled"] += 1
            else:
                slot["failed"] += 1
            slot["tokens_in"] += int(e.get("tokens_in") or 0)
            slot["tokens_out"] += int(e.get("tokens_out") or 0)
            slot["cache_read"] += int(e.get("cache_read") or 0)
            slot["cost"] += int(e.get("cost") or 0)
            slot["upstream_cost"] += int(e.get("upstream_cost") or 0)

        for e in entries:
            bump(e.get(key) or "-", e)
        return buckets

    day_buckets: dict[str, dict[str, int]] = {}
    for e in entries:
        day = time.strftime("%Y-%m-%d", time.localtime(float(e.get("ts") or 0)))
        slot = day_buckets.setdefault(day, {"requests": 0, "ok": 0, "failed": 0, "cancelled": 0, "tokens_in": 0, "tokens_out": 0, "cache_read": 0, "cost": 0, "upstream_cost": 0})
        slot["requests"] += 1
        if e.get("ok"):
            slot["ok"] += 1
        elif e.get("cancelled"):
            slot["cancelled"] += 1
        else:
            slot["failed"] += 1
        slot["tokens_in"] += int(e.get("tokens_in") or 0)
        slot["tokens_out"] += int(e.get("tokens_out") or 0)
        slot["cache_read"] += int(e.get("cache_read") or 0)
        slot["cost"] += int(e.get("cost") or 0)
        slot["upstream_cost"] += int(e.get("upstream_cost") or 0)

    ok_count = sum(1 for e in entries if e.get("ok"))
    cancelled_count = sum(1 for e in entries if e.get("cancelled") and not e.get("ok"))
    latencies = [float(e["latency_ms"]) for e in entries if e.get("ok") and e.get("latency_ms")]
    return {
        "window": {
            "requests": len(entries),
            "ok": ok_count,
            "failed": len(entries) - ok_count - cancelled_count,
            "cancelled": cancelled_count,
            "tokens_in": sum(int(e.get("tokens_in") or 0) for e in entries),
            "tokens_out": sum(int(e.get("tokens_out") or 0) for e in entries),
            "cache_read": sum(int(e.get("cache_read") or 0) for e in entries),
            "revenue": sum(int(e.get("cost") or 0) for e in entries),
            "upstream_cost": sum(int(e.get("upstream_cost") or 0) for e in entries),
            "profit": sum(int(e.get("cost") or 0) - int(e.get("upstream_cost") or 0) for e in entries),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
        },
        "by_token": _bucket("token"),
        "by_model": _bucket("model"),
        "by_channel": _bucket("channel"),
        "by_day": dict(sorted(day_buckets.items())),
    }


atexit.register(close_all)   # 进程退出时关句柄，别让缓冲留在内存
