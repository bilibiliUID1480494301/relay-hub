"""推荐计划：首充返利 + 人数阶梯。

三条业务规则（站长可配，但规则本身写死）：

1. **只有首充才返**：注册就返的模型会招来纯薅羊毛的账号，且无法结算；
2. **阶梯按"已结算人数"算**：推荐 3 人后返 5%、10 人后返 8%，
   未首充的人不计入——否则刷注册就能提档；
3. **返给推荐人的是额度**，不是现金：本站的钱包只有额度一种形态，
   多一种货币就要多一套对账。

防刷的两道闸：

* 推荐码绑定后不可更换，且不能绑自己；
* 每笔返利有上限（`reward_cap`），防止大额充值一次性返穿。
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .atomicio import write_json_atomic

CODE_LEN = 8
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # 去掉易混的 I/O/0/1


@dataclass
class Tier:
    count: int          # 已结算人数门槛（含）
    percent: float      # 返利比例，0.05 = 5%

    def to_dict(self) -> dict[str, Any]:
        return {"count": self.count, "percent": self.percent}


@dataclass
class ReferralConfig:
    enabled: bool = False
    tiers: list[Tier] = field(default_factory=lambda: [Tier(1, 0.05)])
    reward_cap: int = 0          # 单笔返利上限（额度单位），0 = 不封顶
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "reward_cap": self.reward_cap,
                "note": self.note, "tiers": [t.to_dict() for t in self.tiers]}


def load(path: Path) -> ReferralConfig:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ReferralConfig()
    tiers = []
    for item in (raw.get("tiers") or []):
        if isinstance(item, dict):
            try:
                tiers.append(Tier(int(item.get("count") or 0),
                                  max(0.0, min(0.5, float(item.get("percent") or 0)))))
            except (TypeError, ValueError):
                continue
    if not tiers:
        tiers = [Tier(1, 0.05)]
    tiers.sort(key=lambda t: t.count)
    return ReferralConfig(
        enabled=bool(raw.get("enabled")),
        tiers=tiers,
        reward_cap=max(0, int(raw.get("reward_cap") or 0)),
        note=str(raw.get("note") or "")[:200],
    )


def save(path: Path, cfg: ReferralConfig) -> None:
    write_json_atomic(Path(path), cfg.to_dict())


def percent_for(cfg: ReferralConfig, settled: int) -> float:
    """按已结算人数取返利比例。没到最低档返回 0。"""
    best = 0.0
    for tier in cfg.tiers:
        if settled >= tier.count:
            best = max(best, tier.percent)
    return best


@dataclass
class ReferralStore:
    path: Path
    _lock: Any = field(default_factory=lambda: __import__("threading").Lock(), repr=False)

    def _read(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        return {
            "codes": dict(raw.get("codes") or {}),
            "users": dict(raw.get("users") or {}),
        }

    def _write(self, data: dict[str, Any]) -> None:
        write_json_atomic(self.path, data)

    # -- 推荐码 ------------------------------------------------------

    def code_of(self, user_id: str) -> str:
        with self._lock:
            data = self._read()
            for code, owner in data["codes"].items():
                if owner == user_id:
                    return code
            code = self._new_code(data["codes"])
            data["codes"][code] = user_id
            data["users"].setdefault(user_id, {})
            self._write(data)
            return code

    @staticmethod
    def _new_code(existing: dict[str, str]) -> str:
        for _ in range(20):
            code = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))
            if code not in existing:
                return code
        raise RuntimeError("推荐码生成失败（碰撞过多）")

    def bind(self, code: str, invitee_id: str) -> str:
        """绑定推荐关系。返回空串表示成功，否则是拒绝原因。"""
        code = (code or "").strip().upper()
        if not code:
            return "推荐码为空"
        with self._lock:
            data = self._read()
            referrer = data["codes"].get(code)
            if not referrer:
                return "推荐码不存在"
            if referrer == invitee_id:
                return "不能填自己的推荐码"
            profile = data["users"].setdefault(invitee_id, {})
            if profile.get("referrer"):
                return "该账号已绑定推荐人"
            if any(item.get("referrer") == invitee_id for item in data["users"].values()):
                return "该账号已推荐过他人，不能再被推荐"
            profile["referrer"] = referrer
            profile["joined_at"] = time.time()
            self._write(data)
            return ""

    # -- 返利 --------------------------------------------------------

    def on_first_charge(self, cfg: ReferralConfig, user_id: str, amount: int) -> dict[str, Any] | None:
        """首充结算。返回 {"referrer","percent","rebate"} 或 None（不返）。"""
        if not cfg.enabled or amount <= 0:
            return None
        with self._lock:
            data = self._read()
            profile = data["users"].get(user_id) or {}
            referrer = profile.get("referrer")
            if not referrer:
                return None
            if profile.get("settled_at"):
                return None                      # 已经结算过首充
            settled = sum(1 for item in data["users"].values()
                          if item.get("referrer") == referrer and item.get("settled_at"))
            percent = percent_for(cfg, settled + 1)   # 本次计入后的人数
            if percent <= 0:
                return None
            rebate = int(amount * percent)
            if cfg.reward_cap > 0:
                rebate = min(rebate, cfg.reward_cap)
            rebate = max(1, rebate) if amount > 0 else 0
            profile["settled_at"] = time.time()
            profile["rebate"] = rebate
            profile["settled_amount"] = amount
            profile["percent"] = percent
            data["users"][user_id] = profile
            self._write(data)
            return {"referrer": referrer, "percent": percent, "rebate": rebate}

    def stats(self, cfg: ReferralConfig, user_id: str) -> dict[str, Any]:
        with self._lock:
            data = self._read()
            invited = [item for item in data["users"].values()
                       if item.get("referrer") == user_id]
            settled = [item for item in invited if item.get("settled_at")]
            rebate = sum(int(item.get("rebate") or 0) for item in settled)
            return {
                "invited": len(invited),
                "settled": len(settled),
                "rebate": rebate,
                "percent": percent_for(cfg, len(settled)),
                "next": next((t.to_dict() for t in cfg.tiers if t.count > len(settled)), None),
            }
