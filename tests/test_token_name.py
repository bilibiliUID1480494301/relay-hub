# -*- coding: utf-8 -*-
"""令牌/设备名字符白名单（U+200E / U+309A 两次事件）。

真实案例两次：
① 有用户把令牌名设成一个 U+200E（LTR 标记）。Python 的 strip() 不认它
   （Cf 格式字符不是空白），审计日志出现"空白令牌"——没法追人。
② 黑名单堵了零宽字符后，同一用户又用 U+309A（组合半浊音符）+ 全角/发丝
   空格造出三个隐形名令牌——黑名单永远堵不完，改白名单：只保留可见字符
   与普通空格，其余剔除（善意，粘贴带进的剥掉照收），剔完为空才拒绝。
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from relayhub.gateway.tokens import (
    DownstreamToken,
    TokenError,
    clean_token_name,
    token_label,
)


def test_clean_token_name_strips_invisibles() -> None:
    # U+200E 单独出现 → 拒绝
    with pytest.raises(TokenError):
        clean_token_name("‎")
    # 粘贴带进来的：剔掉后还有可读内容 → 善意剥离
    assert clean_token_name("‎我的设备") == "我的设备"
    assert clean_token_name("我的\u200b设备") == "我的设备"
    # 正常名不受影响
    assert clean_token_name("dev-1") == "dev-1"
    # 过长
    with pytest.raises(TokenError):
        clean_token_name("x" * 49)


def test_clean_token_name_whitelist_blocks_combining_and_fancy_space() -> None:
    """② 号事件回归：组合音符与花式空格必须被白名单拦住。"""
    # U+309A 组合半浊音符单独出现 → 剔完为空 → 拒绝
    with pytest.raises(TokenError):
        clean_token_name("゚")
    with pytest.raises(TokenError):
        clean_token_name("゚゚")
    # 组合音符混在可读内容里 → 剥掉收下
    assert clean_token_name("゚我的设备") == "我的设备"
    # 全角空格 U+2003 / 发丝空格 U+200A：单独 → 拒绝；混用 → 剥掉
    with pytest.raises(TokenError):
        clean_token_name("\u2003\u200a")
    assert clean_token_name("我的\u2003设备") == "我的设备"
    # 连续普通空格折叠成一个
    assert clean_token_name("a  b") == "a b"
    # NFC 合成：分解形式的 é 不被组合符号误杀
    assert clean_token_name("e\u0301clair") == "éclair"


def test_token_label_uses_name_plus_tail() -> None:
    """reqlog 归因标识：名字#尾4，与审计 token_hint 同口径。"""
    tok = DownstreamToken(token_id="abcdef1904", name="1", token="rht_x")
    assert token_label(tok) == "1#1904"
    # 无 token_id（旧数据/异常）→ 退回纯名字
    assert token_label(DownstreamToken(token_id="", name="x", token="k")) == "x"
    # 空名字但有 id → "-#abcd"（尾号仍可追人，好过光杆 "-"）
    assert token_label(DownstreamToken(token_id="abcd", name="", token="k")) == "-#abcd"


def test_clean_token_name_allow_empty_for_optional_fields() -> None:
    # 有些入口名字可选（空 → 沿用默认），剥完为空就返回空串而不是报错
    assert clean_token_name("‎", allow_empty=True) == ""


def _login(base: str, username: str, password: str):
    import http.cookiejar

    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def post(path: str, body: dict):
        request = urllib.request.Request(
            base + path, data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json"})
        return opener.open(request, timeout=20)

    return post


def test_panel_rejects_invisible_token_name(tmp_path) -> None:
    """端到端：面板建令牌，名字是 U+200E → 400；带可读内容 → 剥掉收下。"""
    from relayhub.gateway.pool import KeyPool
    from relayhub.gateway.router import KeyPoolRouter
    from relayhub.gateway.service import RelayServer
    from relayhub.gateway.tokens import TokenPool, TokenStore
    from relayhub.gateway.users import User, UserPool, UserStore, hash_password

    users_path = tmp_path / "users.json"
    UserPool(users=[User(user_id="u1", username="bill",
                         password_hash=hash_password("pw-12345678"), quota=-1)]).save(users_path)
    tokens_path = tmp_path / "tokens.json"
    TokenPool().save(tokens_path)
    token_store = TokenStore(tokens_path)

    server = RelayServer(("127.0.0.1", 0), KeyPoolRouter(KeyPool([])),
                         api_key=None, event_delay=0.0,
                         users=UserStore(users_path), tokens=token_store)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    post = _login(base, "bill", "pw-12345678")
    try:
        post("/api/auth/login", {"username": "bill", "password": "pw-12345678"})
        # 纯不可见 → 400
        try:
            post("/api/user/tokens", {"name": "‎"})
            raise AssertionError("应当被拒绝")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400
            assert "不可见" in exc.read().decode("utf-8", "replace")
        # 带可读内容 → 剥掉收下
        resp = post("/api/user/tokens", {"name": "‎我的设备"})
        assert resp.status == 200
        stored = token_store.pool.tokens[0]
        assert stored.name == "我的设备"
    finally:
        server.shutdown()
        server.server_close()


def test_panel_duplicate_token_name_returns_400(tmp_path) -> None:
    """④ 号回归：重名 TokenError 必须转 400，不能漏成兜底 500。

    真实案例：用户重复提交同名令牌，reqlog 里躺了一排
    `unhandled TokenError: token_id 或 name 已存在` 的 500。
    """
    from relayhub.gateway.pool import KeyPool
    from relayhub.gateway.router import KeyPoolRouter
    from relayhub.gateway.service import RelayServer
    from relayhub.gateway.tokens import TokenPool, TokenStore
    from relayhub.gateway.users import User, UserPool, UserStore, hash_password

    users_path = tmp_path / "users.json"
    UserPool(users=[User(user_id="u1", username="bill",
                         password_hash=hash_password("pw-12345678"), quota=-1)]).save(users_path)
    tokens_path = tmp_path / "tokens.json"
    TokenPool().save(tokens_path)

    server = RelayServer(("127.0.0.1", 0), KeyPoolRouter(KeyPool([])),
                         api_key=None, event_delay=0.0,
                         users=UserStore(users_path), tokens=TokenStore(tokens_path))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    post = _login(base, "bill", "pw-12345678")
    try:
        post("/api/auth/login", {"username": "bill", "password": "pw-12345678"})
        assert post("/api/user/tokens", {"name": "dev-a"}).status == 200
        try:
            post("/api/user/tokens", {"name": "dev-a"})
            raise AssertionError("重名应当被拒绝")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400, f"重名应 400，实际 {exc.code}（漏成 500 了）"
    finally:
        server.shutdown()
        server.server_close()
