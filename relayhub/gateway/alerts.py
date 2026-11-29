"""余额/额度预警推送（服务端 WebSocket）。

设计要点：

* **推送不产生副作用**：只在额度跨过阈值时发一条事件，不扣费、不限流；
* **按令牌隔离**：一个下游令牌只能看到自己的余额，看不到别人的；
* **离线即丢**：不在服务端排队，客户端重连时先拿一份快照（`hello` 事件）。
  排队会让"迟到的预警"变成噪音——用户更需要当前值，而不是十分钟前的。
* **阈值可配**：`alerts.json` 里 `low_ratio`（低于初始额度的百分比）
  与 `critical_ratio`（接近耗尽）。
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .atomicio import write_json_atomic


@dataclass
class AlertsConfig:
    enabled: bool = False
    low_ratio: float = 0.2        # 剩余 <= 20% 时提醒
    critical_ratio: float = 0.05  # 剩余 <= 5% 时告警
    min_interval: float = 60.0    # 同一令牌同一级别的最短提醒间隔（秒）


def load(path: Path) -> AlertsConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return AlertsConfig()
    return AlertsConfig(
        enabled=bool(raw.get("enabled")),
        low_ratio=min(1.0, max(0.0, float(raw.get("low_ratio", 0.2)))),
        critical_ratio=min(1.0, max(0.0, float(raw.get("critical_ratio", 0.05)))),
        min_interval=max(5.0, float(raw.get("min_interval", 60.0))),
    )


def save(path: Path, cfg: AlertsConfig) -> None:
    write_json_atomic(Path(path), {
        "enabled": cfg.enabled,
        "low_ratio": cfg.low_ratio,
        "critical_ratio": cfg.critical_ratio,
        "min_interval": cfg.min_interval,
    })


def public(cfg: AlertsConfig) -> dict[str, Any]:
    return {"enabled": cfg.enabled, "low_ratio": cfg.low_ratio,
            "critical_ratio": cfg.critical_ratio, "min_interval": cfg.min_interval}


@dataclass
class Subscriber:
    token_name: str
    send: Any                     # callable(dict) -> None
    user_id: str = ""
    closed: bool = False


@dataclass
class Hub:
    """订阅表。进程内单例，服务端持有。"""

    _lock: Any = field(default_factory=threading.Lock, repr=False)
    _subs: list[Subscriber] = field(default_factory=list, repr=False)
    _last: dict[tuple[str, str], float] = field(default_factory=dict, repr=False)

    def subscribe(self, sub: Subscriber) -> None:
        with self._lock:
            self._subs.append(sub)

    def unsubscribe(self, sub: Subscriber) -> None:
        with self._lock:
            sub.closed = True
            if sub in self._subs:
                self._subs.remove(sub)

    def count(self) -> int:
        with self._lock:
            return len(self._subs)

    def publish(self, event: dict[str, Any], *, token_name: str = "", user_id: str = "") -> int:
        """广播；指定 token_name / user_id 时只发给匹配的订阅者。"""
        sent = 0
        with self._lock:
            targets = list(self._subs)
        for sub in targets:
            if sub.closed:
                continue
            if token_name and sub.token_name != token_name:
                continue
            if user_id and sub.user_id and sub.user_id != user_id:
                continue
            try:
                sub.send(event)
                sent += 1
            except Exception:  # noqa: BLE001 - 单个连接出错不影响其它订阅者
                self.unsubscribe(sub)
        return sent

    def throttle(self, token_name: str, level: str, interval: float) -> bool:
        """同级别提醒的节流。返回 True 表示这次应当发送。"""
        key = (token_name, level)
        now = time.time()
        with self._lock:
            last = self._last.get(key, 0.0)
            if now - last < interval:
                return False
            self._last[key] = now
            return True


def level_for(remaining: float, initial: float, cfg: AlertsConfig) -> str:
    """按剩余比例给出级别："" / low / critical。"""
    if initial <= 0:
        return ""
    ratio = max(0.0, remaining) / initial
    if ratio <= cfg.critical_ratio:
        return "critical"
    if ratio <= cfg.low_ratio:
        return "low"
    return ""


HUB = Hub()
