"""配置根目录定位。

中转站自身的配置/数据根（RELAYHUB_HOME）定位规则：
    RELAYHUB_HOME 非空 -> 就用它
    否则 LOCALAPPDATA 非空 -> <LOCALAPPDATA>/relay-hub
    否则 ~/.local/share/relay-hub
号池、令牌、日志等状态文件都挂在同一个根下，便于整目录备份。
"""

from __future__ import annotations

import os
from pathlib import Path

ENV_RELAYHUB_HOME = "RELAYHUB_HOME"




def _harden_home(path: Path) -> Path:
    """数据根 0700：同机其他用户连目录都进不去（否则 600 文件也能被猜到路径）。"""
    try:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def relayhub_home() -> Path:
    """中转站自己的数据根。

    放 LOCALAPPDATA 下而不是仓库里：号池文件含上游 Key 明文，
    不该跟着版本库走。RELAYHUB_HOME 可覆盖（沙箱实测、测试用）。
    """
    override = os.environ.get(ENV_RELAYHUB_HOME, "").strip()
    if override:
        return _harden_home(Path(override).expanduser())
    base = os.environ.get("LOCALAPPDATA", "").strip()
    root = Path(base) if base else Path.home() / ".local" / "share"
    return root / "relay-hub"


def pool_path() -> Path:
    """上游号池文件。"""
    return relayhub_home() / "pool.json"


def tokens_path() -> Path:
    """下游令牌文件（发给各客户端的 per-device 凭证）。

    与号池分文件：号池存的是上游渠道密钥，这里存的是发给客户端的令牌，
    两者的轮换语义与暴露面不同（README「五」的术语区分），不该混在一个文件里。
    """
    return relayhub_home() / "tokens.json"


def pairing_path() -> Path:
    """配对窗口状态文件（`pair begin` 写、serve 兑换、单次成功后删除）。

    与令牌同理走文件而不是进程内状态：开窗在控制面进程、兑换在数据面进程，
    两个进程唯一可靠的共享物就是文件（与号池/令牌同一套架构约定）。
    """
    return relayhub_home() / "pairing.json"


def audit_path() -> Path:
    """控制面操作审计日志（JSONL，追加写）。"""
    return relayhub_home() / "audit.jsonl"


def toip_station_path() -> Path:
    """TOIP 站点身份（station id + 动态口令种子）。

    口令种子等价于「该站点全部接入能力」，所以它与号池（上游密钥）、
    令牌（下游凭证）分开成第三个文件：三者的轮换节奏与暴露面互不相同，
    混在一个文件里会让「轮换口令」这种纯运维动作有碰到密钥的风险。
    """
    return relayhub_home() / "toip.json"


def toip_tickets_path() -> Path:
    """TOIP 通行证文件（登记口令的哈希 + 插件白名单 + 绑定关系）。

    落盘只存 SHA-256 与尾 4 位提示（与 tokens.json 同纪律），明文只在
    `hubrelay toip ticket` 打印那一次。
    """
    return relayhub_home() / "toip_tickets.json"


def mcp_channels_path() -> Path:
    """MCP 渠道池（上游 MCP server 地址 + 鉴权头）。headers 可能有上游凭证，
    所以走 secretbox 加密落盘，与号池同一纪律。"""
    return relayhub_home() / "mcp_channels.json"


def a2a_agents_path() -> Path:
    """A2A 下游 agent 池（地址 + 接入凭证）。token 是凭证，走 secretbox 加密
    落盘——与号池/MCP 渠道同一纪律。"""
    return relayhub_home() / "a2a_agents.json"


def e2e_identity_path() -> Path:
    """站点 E2E 信封的 X25519 静态私钥（secretbox 加密落盘）。

    与口令种子同一纪律：私钥等价于「能解出所有信封流量」，只在本机本
    账户可解；拷走文件在别的机器上毫无用处。轮换 = 删文件重启（key_id
    变了，客户端拉参数自适应）。"""
    return relayhub_home() / "e2e.json"


def webui_theme_path() -> Path:
    """公网面板外观配置（背景色 / 背景图 URL）。

    独立文件的理由：纯展示偏好，与凭证/策略的敏感度和轮换节奏都不同；
    文件丢了或坏了也只是回到默认外观，不值得挤进任何凭证文件。
    """
    return relayhub_home() / "webui.json"


def plugin_logs_root() -> Path:
    """插件日志根目录（<home>/pluginlogs/<plugin_id>/…）。

    与 requests.jsonl（全局、按令牌分账）分开的理由见 gateway/pluginlogs.py：
    插件是「一个整体」，它的接入事件与调用流水需要能一个目录读完。
    """
    return relayhub_home() / "pluginlogs"


def users_path() -> Path:
    """公网用户文件（用户/密码哈希/额度/计费规则）。"""
    return relayhub_home() / "users.json"


def extern_users_path() -> Path:
    """外部用户库源配置（端点 + 字段映射 + 出站凭据）。

    独立文件的理由：它是「对接别人的账号系统」的配置，与本地用户/额度
    无关；删掉这个文件应当等价于「关掉对接」，而不是把本地用户也带走。
    里面有出站凭据，落盘 0600。
    """
    return relayhub_home() / "extern_users.json"


def site_path() -> Path:
    """站点个性化配置（站点名称），与 users.json 同目录。"""
    return relayhub_home() / "site.json"


def recovery_path() -> Path:
    """TOTP 恢复码（只存哈希）。"""
    return relayhub_home() / "recovery.json"


def drift_path() -> Path:
    """上游响应特征（指纹）变化记录。"""
    return relayhub_home() / "drift.json"


def probes_path() -> Path:
    """探测题结果（人工触发，只读展示）。"""
    return relayhub_home() / "probes.json"


def features_path() -> Path:
    """站点功能开关（如 billing_enabled），与 site.json 同目录。"""
    return relayhub_home() / "features.json"


def policy_path() -> Path:
    """接入策略文件（IP/设备 拉黑与优先名单，后台管理与网关共享）。

    独立文件的理由：策略是「运行中随时改的管理动作」，令牌是「发放时定死的
    配置」——放一起会让两边的写盘互相踩。数据面每请求指纹热加载，
    后台管理改完下一请求即生效。
    """
    return relayhub_home() / "policy.json"


def redeem_codes_path() -> Path:
    """兑换码文件（一次性核销）。"""
    return relayhub_home() / "codes.json"


def accounts_path() -> Path:
    """平台账号文件（可选扩展能力：jobs 做任务用的账号凭证）。

    与号池分文件的理由同令牌：平台账号不参与推理选路，
    凭证来源与轮换节奏也和上游 Key 完全不同。
    """
    return relayhub_home() / "accounts.json"


def requests_log_path() -> Path:
    """请求明细日志（JSONL，一行一次推理请求，只记元数据不记对话内容）。"""
    return relayhub_home() / "requests.jsonl"




def backup_root() -> Path:
    """备份根目录，放在 LOCALAPPDATA 下，避免污染仓库。"""
    return relayhub_home() / "backups"



def launch_sandbox_dir() -> Path:
    """覆盖实测用的隔离目录：放仓库外，避免把 credentials 拷进版本库。"""
    return relayhub_home() / "sandbox"





def mail_path() -> Path:
    """SMTP 配置（含密码，靠文件权限保护）。"""
    return relayhub_home() / "mail.json"


def verify_codes_path() -> Path:
    """邮箱验证码（只存哈希）。"""
    return relayhub_home() / "email_codes.json"


def peer_path() -> Path:
    """站间配对表（含配对密钥，注意文件权限）。"""
    return relayhub_home() / "peers.json"


def guard_path() -> Path:
    """请求安全检测配置（默认不存在 = 关闭）。"""
    return relayhub_home() / "guard.json"


def tools_path() -> Path:
    """OCR / TTS / ASR / Files 的配置与计价（默认不存在 = 关闭）。"""
    return relayhub_home() / "tools.json"


def alerts_path() -> Path:
    """余额/额度预警推送配置（默认关闭）。"""
    return relayhub_home() / "alerts.json"


def notify_path() -> Path:
    """告警推送通道配置（webhook / Bark / Gotify / 邮件）。"""
    return relayhub_home() / "notify.json"


def referral_path() -> Path:
    """推荐计划：阶梯配置与绑定关系（默认关闭）。"""
    return relayhub_home() / "referral.json"


def passkey_path() -> Path:
    """Passkey 凭证（公钥与计数器；私钥永不出设备）。"""
    return relayhub_home() / "passkeys.json"
