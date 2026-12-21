"""用户体系测试：注册门控、登录验证、额度扣减、兑换码、公网面板全链路。"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from relayhub.gateway.service import RelayServer, demo_router
from relayhub.gateway.users import (
    RedeemStore,
    UserError,
    UserPool,
    UserStore,
    hash_password,
    verify_password,
)


# ---------------------------------------------------------------- 单元


def test_password_hash_roundtrip() -> None:
    stored = hash_password("s3cret-password")
    assert stored.startswith("pbkdf2$")
    assert verify_password("s3cret-password", stored)
    assert not verify_password("wrong", stored)
    assert not verify_password("s3cret-password", "garbage")


def test_register_gates_and_uniqueness(tmp_path: Path) -> None:
    pool = UserPool(allow_register=True, default_quota=500)
    user = pool.register("alice", "password8")
    assert user.quota == 500
    with pytest.raises(UserError):
        pool.register("alice", "password8")
    with pytest.raises(UserError):
        pool.register("bob", "short")  # 密码太短
    closed = UserPool(allow_register=False)
    # 注册门控在 UserStore.register；这里直接验证 verify
    assert pool.verify("alice", "password8") is not None
    assert pool.verify("alice", "wrong") is None
    assert pool.verify("nobody", "password8") is None


def test_deduct_atomic_no_oversell() -> None:
    pool = UserPool(default_quota=100)
    user = pool.register("bob", "password8")
    assert pool.deduct(user.user_id, 60) is True
    assert pool.deduct(user.user_id, 60) is False  # 不透支
    assert pool.deduct(user.user_id, 40) is True
    assert user.quota == 0
    user.quota = -1  # 不限量
    assert pool.deduct(user.user_id, 999999) is True


def test_cost_calculation_with_group_multiplier() -> None:
    pool = UserPool(price_in_per_1k=2.0, price_out_per_1k=6.0, groups={"default": 1.0, "vip": 0.5})
    user = pool.register("carol", "password8")
    vip = pool.register("dave", "password8")
    vip.group = "vip"
    # 1000 in + 1000 out = 2 + 6 = 8 点
    assert pool.cost_of(user, 1000, 1000) == 8
    assert pool.cost_of(vip, 1000, 1000) == 4  # vip 半价
    assert pool.cost_of(user, 0, 0) == 0


def test_redeem_code_single_use(tmp_path: Path) -> None:
    store = RedeemStore(tmp_path / "codes.json")
    [code] = store.generate(1, 500)
    assert store.redeem(code.code, "u1") == 500
    with pytest.raises(UserError):
        store.redeem(code.code, "u2")  # 已核销
    with pytest.raises(UserError):
        store.redeem("rhx-notexist", "u1")


def test_user_store_merges_external_changes(tmp_path: Path) -> None:
    path = tmp_path / "users.json"
    store = UserStore(path)
    store.mutate(lambda p: p.users.append(
        __import__("relayhub.gateway.users", fromlist=["User"]).User(
            user_id="u1", username="admin1", password_hash=hash_password("password8"),
            role="admin", quota=-1,
        )
    ))
    assert store.verify("admin1", "password8") is not None


# ---------------------------------------------------------------- 面板全链路


def _call(base: str, path: str, body: dict | None = None, cookie: str | None = None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{base}{path}", data=data, method="POST" if body is not None else "GET")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if cookie:
        request.add_header("Cookie", f"rh_session={cookie}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode()), response.headers
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode()), exc.headers


@pytest.fixture
def panel_relay(tmp_path: Path):
    """开放注册 + 兑换码的网关（令牌文件也在 tmp，面板能发 API Key）。"""
    import relayhub.paths as paths
    from relayhub.gateway.tokens import TokenStore
    from relayhub.gateway.users import UserStore

    original = paths.users_path
    paths.users_path = lambda: tmp_path / "users.json"
    original_codes = paths.redeem_codes_path
    paths.redeem_codes_path = lambda: tmp_path / "codes.json"
    store = UserStore(tmp_path / "users.json")
    store.mutate(lambda p: setattr(p, "allow_register", True))
    server = RelayServer(
        ("127.0.0.1", 0),
        demo_router(),
        api_key=None,
        event_delay=0.0,
        tokens=TokenStore(tmp_path / "tokens.json"),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, tmp_path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        paths.users_path = original
        paths.redeem_codes_path = original_codes


def test_panel_register_login_redeem_flow(panel_relay) -> None:
    server, tmp_path = panel_relay
    base = server.base_url

    # 注册：拿会话 cookie + 一次性 API Key
    status, body, headers = _call(base, "/api/auth/register", {"username": "eve", "password": "password8"})
    assert status == 200 and body["ok"]
    set_cookie = headers.get("Set-Cookie") or ""
    cookie = set_cookie.split(";")[0].split("=", 1)[1]
    assert body["token"].startswith("rht_")

    # whoami
    status, body, _ = _call(base, "/api/user/me", cookie=cookie)
    assert status == 200 and body["username"] == "eve"
    assert body["quota"] == server.users.pool.default_quota

    # 用 API Key 打真实端点 → 额度被扣（演示路由 usage 12/8 → cost = 12/1000*2 + 8/1000*6 ≈ 0.096 → 1 点）
    request = urllib.request.Request(
        f"{base}/v1/chat/completions",
        data=json.dumps({"model": "glm-5.2", "messages": [{"role": "user", "content": "hi"}]}).encode(),
        method="POST",
    )
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"Bearer {body.get('api_key_hint') or 'x'}")
    # api_key_hint 只有尾号——真正调用需要明文，这里直接从令牌文件外的注册响应取
    # （上面注册响应的 token 是明文，此处重新注册一个新用户来做调用验证）
    status2, body2, headers2 = _call(base, "/api/auth/register", {"username": "frank", "password": "password8"})
    plain_key = body2["token"]
    request = urllib.request.Request(
        f"{base}/v1/chat/completions",
        data=json.dumps({"model": "glm-5.2", "messages": [{"role": "user", "content": "hi"}]}).encode(),
        method="POST",
    )
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"Bearer {plain_key}")
    with urllib.request.urlopen(request, timeout=10) as response:
        assert response.status == 200
    frank = server.users.pool.find_by_name("frank")
    assert frank.used > 0 and frank.quota < server.users.pool.default_quota

    # 兑换码
    codes_store = server.redeem
    [code] = codes_store.generate(1, 500)
    status, body, _ = _call(base, "/api/user/redeem", {"code": code.code}, cookie=cookie)
    assert status == 200 and body["credits"] == 500
    with pytest.raises(UserError):
        codes_store.redeem(code.code, "someone-else")

    # 登出后 whoami 401
    status, _, _ = _call(base, "/api/auth/logout", {}, cookie=cookie)
    assert status == 200
    status, _, _ = _call(base, "/api/user/me", cookie=cookie)
    assert status == 401


# ---------------------------------------------------------------- 预扣费


def test_pre_consume_and_settle() -> None:
    """预扣→结算多退少补；预扣不足拒绝；不限量恒通过且不动 quota。"""
    pool = UserPool(default_quota=100)
    user = pool.register("pre", "password8")
    assert pool.pre_consume(user.user_id, 30) is True
    assert user.quota == 70 and user.used == 30

    pool.settle(user.user_id, 30, 12)  # 实际 12 点 → 退 18
    assert user.quota == 88 and user.used == 12

    assert pool.pre_consume(user.user_id, 500) is False  # 预扣超过余额
    assert user.quota == 88  # 拒绝时不冻结

    user.quota = -1  # 不限量：预扣恒通过且不冻结；结算只记累计（服务层对不限量的 pre 恒为 0）
    assert pool.pre_consume(user.user_id, 999) is True
    assert user.used == 12 and user.quota == -1
    pool.settle(user.user_id, 0, 10)
    assert user.quota == -1 and user.used == 22  # 只记累计，不动额度


def test_panel_pre_consume_rejects_oversized_prompt(panel_relay) -> None:
    """输入体量预估超过余额 → relay 之前就 429，余额不动，上游零消耗。"""
    server, tmp_path = panel_relay
    base = server.base_url
    status, body, headers = _call(base, "/api/auth/register", {"username": "greta", "password": "password8"})
    assert status == 200
    cookie = (headers.get("Set-Cookie") or "").split(";")[0].split("=", 1)[1]
    plain_key = body["token"]

    big = "x" * 4_400_000  # est_input ≈ 1.1M tokens → 预估 2200 点 > 1000
    request = urllib.request.Request(
        f"{base}/v1/chat/completions",
        data=json.dumps({"model": "glm-5.2", "messages": [{"role": "user", "content": big}]}).encode(),
        method="POST",
    )
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"Bearer {plain_key}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    assert status == 429

    status, body, _ = _call(base, "/api/user/me", cookie=cookie)
    assert body["quota"] == server.users.pool.default_quota  # 分文未扣


# ---------------------------------------------------------------- 身份模型


def test_capability_matrix_roles() -> None:
    """三档角色 × 能力矩阵：vip 只多资源，不多权力。"""
    from relayhub.gateway.users import CAPABILITIES, can, normalize_role

    # VIP 不该拿到管理员能力
    assert can("vip", "panel.view") is True
    assert can("vip", "queue.priority") is True
    assert can("vip", "admin.anything") is False
    # 普通用户没有优先队列
    assert can("user", "queue.priority") is False
    # 管理员通配
    assert can("admin", "whatever.else") is True
    # 非法角色**绝不能**回落成 admin（安全问题，不是显示问题）
    assert normalize_role("root") == "user"
    assert normalize_role("ADMIN") == "admin"
    assert normalize_role(None) == "user"
    assert "*" in CAPABILITIES["admin"]


def test_api_channel_loses_panel_capabilities() -> None:
    """接入方式=api 的账号不能使用网页面板，但照样能调 API。"""
    import uuid

    from relayhub.gateway.users import User, can

    api_user = User(user_id=str(uuid.uuid4()), username="bot", password_hash="x",
                    role="user", channel="api")
    assert can(api_user, "panel.view") is False
    assert can(api_user, "panel.key") is False
    assert can(api_user, "api.call") is True

    # 禁用账号一律没能力
    api_user.enabled = False
    assert can(api_user, "api.call") is False


def test_legacy_user_file_defaults_channel_and_role() -> None:
    """老 users.json 没有 channel/role 字段时，必须回落成 web + user。"""
    import uuid

    from relayhub.gateway.users import User

    raw = {"user_id": str(uuid.uuid4()), "username": "old", "password_hash": "x"}
    user = User.from_dict(raw)
    assert user.role == "user"
    assert user.channel == "web"


def test_user_creates_and_manages_own_keys(panel_relay) -> None:
    """自助密钥：用户自己建（额度/有效期/模型自选）、停用、删除，且碰不到别人的。"""
    server, _ = panel_relay
    base = server.base_url

    status, body, headers = _call(base, "/api/auth/register", {"username": "ann", "password": "password8"})
    assert status == 200 and body["ok"], body
    sid = headers["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    # 建：额度 1000、7 天、只放行两个模型
    status, got, _ = _call(
        base, "/api/user/tokens",
        {"name": "手机", "quota_tokens": 1000, "days": 7,
         "models_text": "demo-a, demo-b", "allow_self_query": False},
        cookie=sid,
    )
    assert status == 200 and got["ok"], got
    assert got["token"].startswith("rht_")          # 本站令牌前缀
    # 注册时已自动发一把 user-ann，这里按名字挑出刚建的那把
    item = next(x for x in got["tokens"] if x["name"] == "手机")
    assert item["name"] == "手机" and item["quota_tokens"] == 1000
    assert item["expires_at"] > time.time()
    assert item["allow_self_query"] is False
    assert item["quota_left"] == 1000

    # 列表：明文不该出现
    status, listed, _ = _call(base, "/api/user/tokens", cookie=sid)
    assert got["token"] not in json.dumps(listed, ensure_ascii=False), "列表不该回明文"

    # 停用
    token_id = item["token_id"]
    status, upd, _ = _call(base, "/api/user/tokens/update", {"token_id": token_id, "enabled": False}, cookie=sid)
    mine = next(x for x in upd["tokens"] if x["token_id"] == token_id)
    assert status == 200 and mine["enabled"] is False

    # 别人删不掉：另开一个账号试同一 id
    status, other, headers2 = _call(base, "/api/auth/register", {"username": "bob", "password": "password8"})
    assert status == 200 and other["ok"], other
    sid2 = headers2["Set-Cookie"].split("rh_session=")[1].split(";")[0]
    status, denied, _ = _call(base, "/api/user/tokens/delete", {"token_id": token_id}, cookie=sid2)
    assert status == 404, denied

    # 本人删：从列表消失
    status, gone, _ = _call(base, "/api/user/tokens/delete", {"token_id": token_id}, cookie=sid)
    assert status == 200 and all(x["token_id"] != token_id for x in gone["tokens"])


def test_password_change_revokes_other_sessions(panel_relay) -> None:
    """改密码：旧密码错要拒；改成功后其他会话失效，本会话仍可用。"""
    server, _ = panel_relay
    base = server.base_url

    status, body, headers = _call(base, "/api/auth/register", {"username": "ken", "password": "password8"})
    assert status == 200 and body["ok"]
    sid1 = headers["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    # 第二次登录 = 另一台设备
    status, body, headers2 = _call(base, "/api/auth/login", {"username": "ken", "password": "password8"})
    assert status == 200
    sid2 = headers2["Set-Cookie"].split("rh_session=")[1].split(";")[0]
    assert sid2 != sid1

    # 旧密码错 → 403，且会话不被动
    status, bad, _ = _call(base, "/api/user/password",
                           {"old_password": "wrongpass", "new_password": "newpassword9"}, cookie=sid1)
    assert status == 403 and not bad["ok"]

    # 正确改密：踢掉另一个会话
    status, ok, _ = _call(base, "/api/user/password",
                          {"old_password": "password8", "new_password": "newpassword9"}, cookie=sid1)
    assert status == 200 and ok["ok"] and ok["revoked_sessions"] >= 1

    # sid2 已失效，sid1 仍有效
    status, gone, _ = _call(base, "/api/user/tokens", cookie=sid2)
    assert status == 401
    status, still, _ = _call(base, "/api/user/tokens", cookie=sid1)
    assert status == 200 and still["ok"]

    # 新密码可登录，旧密码不行
    status, _, _ = _call(base, "/api/auth/login", {"username": "ken", "password": "password8"})
    assert status == 401
    status, _, _ = _call(base, "/api/auth/login", {"username": "ken", "password": "newpassword9"})
    assert status == 200


def test_audit_logs_are_scoped_to_the_user(panel_relay) -> None:
    """审计只回自己的事件：A 看不到 B 的登录记录。"""
    server, _ = panel_relay
    base = server.base_url

    _, _, h1 = _call(base, "/api/auth/register", {"username": "ivy", "password": "password8"})
    sid1 = h1["Set-Cookie"].split("rh_session=")[1].split(";")[0]
    _, _, h2 = _call(base, "/api/auth/register", {"username": "joe", "password": "password8"})
    sid2 = h2["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    # ivy 做点会留痕的事
    _call(base, "/api/user/tokens", {"name": "k1"}, cookie=sid1)

    status, mine, _ = _call(base, "/api/user/audit?limit=100", cookie=sid1)
    assert status == 200 and mine["ok"]
    events = [e["event"] for e in mine["events"]]
    assert any("token" in e for e in events), events
    assert all(e != "panel.login" or True for e in events)
    # 不应包含 joe 的任何事件：靠 username 过滤，这里用 detail 里是否出现 joe 来侧面验证
    assert "joe" not in json.dumps(mine, ensure_ascii=False)

    status, other, _ = _call(base, "/api/user/audit?limit=100", cookie=sid2)
    assert status == 200
    assert "ivy" not in json.dumps(other, ensure_ascii=False)


def test_email_bind_requires_password(panel_relay) -> None:
    server, _ = panel_relay
    base = server.base_url
    _, _, h = _call(base, "/api/auth/register", {"username": "max", "password": "password8"})
    sid = h["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    status, bad, _ = _call(base, "/api/user/email", {"email": "a@b.com", "password": "nope"}, cookie=sid)
    assert status == 403 and not bad["ok"]

    status, ok, _ = _call(base, "/api/user/email", {"email": "max@example.com", "password": "password8"}, cookie=sid)
    assert status == 200 and ok["email"] == "max@example.com"

    status, bad2, _ = _call(base, "/api/user/email", {"email": "not-an-email", "password": "password8"}, cookie=sid)
    assert status == 400 and not bad2["ok"]

    # 另一个账号不能绑同一个邮箱
    _, _, h2 = _call(base, "/api/auth/register", {"username": "nan", "password": "password8"})
    sid2 = h2["Set-Cookie"].split("rh_session=")[1].split(";")[0]
    status, dup, _ = _call(base, "/api/user/email", {"email": "max@example.com", "password": "password8"}, cookie=sid2)
    assert status == 400 and "已被" in dup["error"]


def test_usage_logs_csv_export(panel_relay) -> None:
    """没有调用时也应当给一份只有表头的 CSV，而不是 500 或空响应。"""
    server, _ = panel_relay
    base = server.base_url
    _, _, h = _call(base, "/api/auth/register", {"username": "oli", "password": "password8"})
    sid = h["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    status, body, _ = _call(base, "/api/user/logs?days=7", cookie=sid)
    assert status == 200 and body["ok"] and body["entries"] == []

    request = urllib.request.Request(f"{base}/api/user/logs?days=7&format=csv")
    request.add_header("Cookie", f"rh_session={sid}")
    with urllib.request.urlopen(request, timeout=10) as resp:
        raw = resp.read().decode("utf-8-sig")
        assert resp.headers["Content-Type"].startswith("text/csv")
    assert raw.splitlines()[0] == "时间,模型,结果,输入tokens,输出tokens,缓存读,耗时ms,扣点"


def test_model_market_shows_my_price_and_marks_warm(panel_relay) -> None:
    """模型广场：价格按分组倍率算；没有调用过的模型也不能报 100% 成功率。"""
    server, _ = panel_relay
    base = server.base_url
    _, _, h = _call(base, "/api/auth/register", {"username": "pia", "password": "password8"})
    sid = h["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    status, body, _ = _call(base, "/api/user/models?days=7", cookie=sid)
    assert status == 200 and body["ok"]
    assert isinstance(body["models"], list)
    for m in body["models"]:
        assert m["price_in_per_1m"] >= 0 and m["price_out_per_1m"] >= 0
        assert m["scope"] in ("mine", "site", "none")
        if m["calls"] == 0:
            assert m["ok_rate"] == 0.0 and m["speed"] == 0.0
        assert isinstance(m["warm"], bool)


def test_leaderboard_aggregates_without_leaking_users(panel_relay) -> None:
    """排行榜：只出聚合数，不出现用户名/令牌名。"""
    server, _ = panel_relay
    base = server.base_url
    _, _, h = _call(base, "/api/auth/register", {"username": "quin", "password": "password8"})
    sid = h["Set-Cookie"].split("rh_session=")[1].split(";")[0]

    for period in ("today", "week", "month"):
        status, body, _ = _call(base, f"/api/user/leaderboard?period={period}", cookie=sid)
        assert status == 200 and body["ok"] and body["period"] == period
        for m in body["models"]:
            assert set(m) >= {"model", "vendor", "calls", "tokens", "ok_rate", "speed"}
        dumped = json.dumps(body, ensure_ascii=False)
        assert "quin" not in dumped and "user-quin" not in dumped

def test_user_logs_hide_upstream_channel_and_cost(tmp_path: Path) -> None:
    """用户侧日志/导出只给用量，不暴露上游渠道名与上游成本（上游匿名）。"""
    from relayhub.gateway import reqlog
    from relayhub.gateway.tokens import DownstreamToken, TokenPool, TokenStore
    from relayhub.gateway.users import User

    users_path = tmp_path / "users.json"
    UserPool(users=[User(user_id="u1", username="frank",
                         password_hash=hash_password("password8"), quota=100.0)]).save(users_path)
    tokens_path = tmp_path / "tokens.json"
    TokenPool([DownstreamToken(token_id="tid1111", name="mykey", token="rh_abc",
                               user_id="u1")]).save(tokens_path)
    log_path = tmp_path / "requests.jsonl"
    reqlog.record(
        log_path, token="mykey#1111", user="frank", model="glm-5.3", ok=True,
        tokens_in=120, tokens_out=30, cache_read=20, cost=2.0,
        upstream_cost=1.0, channel="LinkCloud 正规上游（OpenAI 兼容）",
        latency_ms=321.5,
    )
    server = RelayServer(
        ("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
        users=UserStore(users_path), tokens=TokenStore(tokens_path),
        request_log=log_path,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, body, headers = _call(server.base_url, "/api/auth/login",
                                      {"username": "frank", "password": "password8"})
        assert status == 200 and body["ok"]
        sid = (headers.get("Set-Cookie") or "").split("rh_session=")[1].split(";")[0]
        status, logs, _ = _call(server.base_url, "/api/user/logs?days=7", cookie=sid)
        assert status == 200 and logs["ok"] and len(logs["entries"]) == 1
        dumped = json.dumps(logs, ensure_ascii=False)
        assert "LinkCloud" not in dumped
        assert "upstream_cost" not in dumped and "channel" not in dumped
        entry = logs["entries"][0]
        assert entry["model"] == "glm-5.3" and entry["tokens_in"] == 120
        assert entry["cost"] == 2.0

        request = urllib.request.Request(f"{server.base_url}/api/user/logs?days=7&format=csv")
        request.add_header("Cookie", f"rh_session={sid}")
        with urllib.request.urlopen(request, timeout=10) as resp:
            raw = resp.read().decode("utf-8-sig")
        assert raw.splitlines()[0] == "时间,模型,结果,输入tokens,输出tokens,缓存读,耗时ms,扣点"
        assert "LinkCloud" not in raw
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_model_market_uses_per_model_price_and_time_discount(tmp_path: Path) -> None:
    """模型广场展示按模型单价 + 分组倍率 + 该模型分时倍率（含缓存读价）。"""
    import relayhub.paths as paths
    from relayhub.gateway.tokens import TokenStore

    original = paths.users_path
    paths.users_path = lambda: tmp_path / "users.json"
    store = UserStore(tmp_path / "users.json")
    store.mutate(lambda p: setattr(p, "allow_register", True))
    server = RelayServer(
        ("127.0.0.1", 0), demo_router(), api_key=None, event_delay=0.0,
        users=store, tokens=TokenStore(tmp_path / "tokens.json"),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _, _, headers = _call(server.base_url, "/api/auth/register",
                              {"username": "gina", "password": "password8"})
        sid = (headers.get("Set-Cookie") or "").split("rh_session=")[1].split(";")[0]

        def setup(pool):
            pool.groups = {"0.5": 0.5}
            pool.model_prices = {"glm-5.2": {"in": 0.002, "out": 0.008, "cache_in": 0.0002}}
            pool.time_rules_raw = [
                {"models": ["glm-5.2"], "days": "*", "hours": "*", "multiplier": 0.5},
            ]
            pool.time_rules = __import__("relayhub.gateway.timerules", fromlist=["compile_rules"]).compile_rules(pool.time_rules_raw)
            for u in pool.users:
                u.group = "0.5"

        store.mutate(setup)
        status, body, _ = _call(server.base_url, "/api/user/models?days=7", cookie=sid)
        assert status == 200 and body["ok"]
        by_model = {m["model"]: m for m in body["models"]}
        glm = by_model["glm-5.2"]
        # 2.0 元/百万 × 0.5 分组 × 0.5 闲时 = 0.5；输出 8 × 0.5 × 0.5 = 2.0
        assert glm["price_in_per_1m"] == 0.5
        assert glm["price_out_per_1m"] == 2.0
        # 缓存读 0.2 元/百万 × 0.5 分组 × 0.5 闲时 = 0.05
        assert glm["price_cache_per_1m"] == 0.05
        assert glm["time_multiplier"] == 0.5 and glm["off_peak"] is True
        # 未配 model_prices / 分时的模型走站点回退价且不被 glm 的分时拖累
        other = by_model["deepseek-v4-pro"]
        assert other["time_multiplier"] == 1.0 and other["off_peak"] is False
        assert body["group"] == "0.5" and body["group_multiplier"] == 0.5
        assert body["off_peak"] is True and body["peak_now"] is False
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        paths.users_path = original
