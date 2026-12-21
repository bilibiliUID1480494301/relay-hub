"""请求记录带用户 + 服务器上次服务中断时间。

  * 下游令牌名允许跨用户重名（token_label 只加了 token_id 尾4），日志必须能按人看；
  * 服务器状态要能看出「上一次服务中断（重启/回收）发生在什么时候」。
"""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from relayhub.gateway import reqlog, serverstat
from relayhub.gateway.pool import PROTOCOL_ANTHROPIC, KeyPool
from relayhub.gateway.router import KeyPoolRouter
from relayhub.gateway.service import RelayServer
from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
from relayhub.gateway.users import User, UserPool, UserStore
from support import FakeUpstream, make_key


# ---------------------------------------------------------------- reqlog


def test_reqlog_user_field_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "requests.jsonl"
    reqlog.record(path, token="同名#aaaa", user="alice", model="m", ok=True)
    reqlog.record(path, token="同名#bbbb", user="bob", model="m", ok=True)
    reqlog.record(path, token="master", model="m", ok=True)
    entries = reqlog.tail(path)
    assert entries[0]["user"] == "alice"
    assert entries[1]["user"] == "bob"
    assert "user" not in entries[2]  # 无归属用户时不写键，老日志行保持同构


# ---------------------------------------------------------------- serverstat


def test_serverstat_tracks_last_interrupt(tmp_path: Path) -> None:
    first = serverstat.mark_boot(tmp_path, started_at=1000.0)
    assert first["last_interrupt_at"] is None
    assert first["boot_count"] == 1

    serverstat.touch(tmp_path, 1000.0)
    rt = json.loads((tmp_path / serverstat.RUNTIME_NAME).read_text(encoding="utf-8"))
    seen = rt["last_seen"]
    assert seen > 0

    # 第二次启动：上次中断时间 = 上一次心跳的最后时刻
    second = serverstat.mark_boot(tmp_path, started_at=seen + 60)
    assert second["last_interrupt_at"] == seen
    assert second["boot_count"] == 2
    assert second["first_started_at"] == 1000.0

    # 同 started_at 重复调用不覆盖中断时间
    again = serverstat.mark_boot(tmp_path, started_at=seen + 60)
    assert again["last_interrupt_at"] == seen

    # 旧进程的心跳不能覆盖新进程的记录
    serverstat.touch(tmp_path, 1000.0)
    rt2 = json.loads((tmp_path / serverstat.RUNTIME_NAME).read_text(encoding="utf-8"))
    assert rt2["started_at"] == seen + 60

    st = serverstat.status(tmp_path, started_at=seen + 60)
    assert st["last_interrupt_at"] == seen
    assert st["started_at"] == seen + 60
    assert st["boot_count"] == 2


def test_status_without_runtime_degrades(tmp_path: Path) -> None:
    st = serverstat.status(tmp_path, started_at=0)
    assert st["last_interrupt_at"] is None
    assert st["boot_count"] is None


# ---------------------------------------------------------------- 网关接线


def test_gateway_log_carries_platform_user(tmp_path: Path) -> None:
    """令牌绑定用户后，请求明细带平台账号用户名（同名令牌按人分得开）。"""
    with FakeUpstream(PROTOCOL_ANTHROPIC) as up:
        key = make_key("ch", up.base_url, PROTOCOL_ANTHROPIC)
        router = KeyPoolRouter(KeyPool([key]))
        users_path = tmp_path / "users.json"
        UserPool(users=[User(user_id="u1", username="alice",
                             password_hash="x", quota=100000)]).save(users_path)
        store = UserStore(users_path)
        tokens_path = tmp_path / "tokens.json"
        TokenPool([
            DownstreamToken(token_id="t1", name="同名", token="sk-one",
                            models=("glm-5.2",), user_id="u1"),
            DownstreamToken(token_id="t2", name="同名", token="sk-two",
                            models=("glm-5.2",)),
        ]).save(tokens_path)
        log_path = tmp_path / "requests.jsonl"
        server = RelayServer(("127.0.0.1", 0), router, api_key=None, event_delay=0.0,
                             users=store, tokens=TokenStore(tokens_path),
                             request_log=log_path)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for tk in ("sk-one", "sk-two"):
                req = urllib.request.Request(
                    server.base_url + "/v1/messages",
                    data=json.dumps({"model": "glm-5.2", "max_tokens": 8,
                                     "messages": []}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "x-api-key": tk})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    resp.read()
        finally:
            server.shutdown()
            server.server_close()
        entries = reqlog.tail(log_path)
        assert len(entries) == 2
        assert entries[0]["user"] == "alice"
        assert "user" not in entries[1]   # 未绑定用户的令牌不写 user 键
        assert entries[0]["token"] != entries[1]["token"]  # 同名靠尾4区分


def test_admin_panel_shows_user_column_and_last_interrupt() -> None:
    from relayhub.gateway import admin as admin_module

    html = admin_module.PAGE_HTML
    assert "<th>令牌</th><th>用户</th>" in html
    assert "上次服务中断" in html
    assert "last_interrupt_at" in html
