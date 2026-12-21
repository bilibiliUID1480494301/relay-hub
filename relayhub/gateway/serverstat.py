"""管理面「服务器状态」：只读、无凭据、缺依赖就降级。

psutil 是**可选依赖**：有它出内存/负载细节，没有就只给磁盘与进程基础信息，
绝不因为少装一个包让管理面报错。
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .atomicio import write_json_atomic


def _memory() -> dict[str, Any]:
    try:
        import psutil  # noqa: PLC0415

        proc = psutil.Process()
        info = proc.memory_info()
        return {
            "source": "psutil",
            "rss_mb": round(info.rss / 1048576, 1),
            "vms_mb": round(info.vms / 1048576, 1),
            "system_total_mb": round(psutil.virtual_memory().total / 1048576, 1),
            "system_used_pct": psutil.virtual_memory().percent,
        }
    except Exception:  # noqa: BLE001
        return {"source": "none", "rss_mb": None, "vms_mb": None,
                "system_total_mb": None, "system_used_pct": None}


def _load() -> float | None:
    try:
        return round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        return None          # Windows 没有 getloadavg


def _dir_size(path: Path, limit: int = 20000) -> tuple[float, int]:
    total, count = 0, 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
                count += 1
            except OSError:
                continue
            if count >= limit:
                return round(total / 1048576, 1), count
    return round(total / 1048576, 1), count


def status(home: Path, started_at: float) -> dict[str, Any]:
    home = Path(home)
    disk: dict[str, Any] = {"path": str(home)}
    try:
        usage = shutil.disk_usage(home if home.exists() else Path.home())
        disk.update(
            total_gb=round(usage.total / 1073741824, 1),
            free_gb=round(usage.free / 1073741824, 1),
            used_pct=round(usage.used / usage.total * 100, 1) if usage.total else 0.0,
        )
    except OSError:
        disk.update(total_gb=None, free_gb=None, used_pct=None)

    size_mb, file_count = _dir_size(home) if home.exists() else (0.0, 0)
    runtime = _read_runtime(home)
    return {
        "pid": os.getpid(),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "platform": platform.platform(terse=True),
        "uptime_s": int(time.time() - started_at) if started_at else None,
        "threads": threading.active_count(),
        "load1": _load(),
        "memory": _memory(),
        "disk": disk,
        "data": {"home": str(home), "size_mb": size_mb, "files": file_count},
        # 运行态：本次启动时间 / 上次服务中断时间（上一次心跳的最后时刻，误差≤心跳间隔）
        "started_at": runtime.get("started_at"),
        "last_interrupt_at": runtime.get("last_interrupt_at"),
        "first_started_at": runtime.get("first_started_at"),
        "boot_count": runtime.get("boot_count"),
    }
RUNTIME_NAME = "_runtime.json"
HEARTBEAT_INTERVAL = 30.0


def _runtime_path(home: Path) -> Path:
    return Path(home) / RUNTIME_NAME


def _read_runtime(home: Path) -> dict[str, Any]:
    try:
        data = json.loads(_runtime_path(home).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def mark_boot(home: Path, started_at: float | None = None) -> dict[str, Any]:
    """进程启动时登记：把上一次存活到的最后时刻记为「上次服务中断时间」。

    同一 started_at 重复调用不覆盖（避免重启流程里重复调用把中断时间冲掉）。
    """
    now = time.time()
    started = float(started_at if started_at is not None else now)
    old = _read_runtime(home)
    if old.get("started_at") == started:
        return old
    prev_seen = old.get("last_seen") or old.get("started_at")
    try:
        last_interrupt = float(prev_seen) if prev_seen else None
    except (TypeError, ValueError):
        last_interrupt = None
    record = {
        "started_at": started,
        "last_seen": now,
        "last_interrupt_at": last_interrupt,
        "boot_count": int(old.get("boot_count") or 0) + 1,
        "first_started_at": old.get("first_started_at") or started,
    }
    try:
        write_json_atomic(_runtime_path(home), record)
    except OSError:
        pass
    return record


def touch(home: Path, started_at: float | None = None) -> None:
    """心跳：只更新 last_seen，启动时记下的中断时间等字段原样保留。"""
    old = _read_runtime(home)
    if not old:
        return
    if started_at is not None and old.get("started_at") != started_at:
        return  # 别的进程（更新的启动）已接管，旧心跳不要写回去
    old["last_seen"] = time.time()
    try:
        write_json_atomic(_runtime_path(home), old)
    except OSError:
        pass


def heartbeat_loop(home: Path, started_at: float | None = None,
                   interval: float = HEARTBEAT_INTERVAL) -> None:
    while True:
        time.sleep(interval)
        touch(Path(home), started_at)


def start_runtime(home: Path, started_at: float | None = None,
                  interval: float = HEARTBEAT_INTERVAL) -> dict[str, Any]:
    """serve 启动时调用：登记启动（得到上次中断时间）并起心跳线程。"""
    record = mark_boot(home, started_at)
    threading.Thread(
        target=heartbeat_loop,
        args=(Path(home), record.get("started_at") if record else started_at, interval),
        daemon=True,
        name="runtime-heartbeat",
    ).start()
    return record
