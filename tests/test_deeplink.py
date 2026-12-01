# -*- coding: utf-8 -*-
"""一键配置深链：六种客户端的 URI 生成。

重点验证"能不能被对端解析"：协议前缀、参数名、base64 载荷是否可还原。
真实客户端有没有吃下这些链接，只能在真机上点一次——这里守住格式。
"""

from __future__ import annotations

import base64
import json
import urllib.parse

import pytest

from relayhub.gateway import deeplink


def _cfg() -> deeplink.Config:
    return deeplink.Config(base_url="https://hub.example.com/", api_key="rht_secret",
                           model="glm-5.2", site_name="测试站")


def test_openai_base_has_v1() -> None:
    assert _cfg().openai_base == "https://hub.example.com/v1"


def test_ccswitch_anthropic_and_codex() -> None:
    claude = deeplink.ccswitch(_cfg(), app="claude")
    parsed = urllib.parse.urlparse(claude)
    assert parsed.scheme == "ccswitch" and parsed.netloc == "import"
    query = urllib.parse.parse_qs(parsed.query)
    assert query["resource"] == ["provider"]
    assert query["apiKey"] == ["rht_secret"]
    assert query["configFormat"] == ["anthropic"]
    assert query["endpoint"] == ["https://hub.example.com"]      # Claude 用根地址

    codex = deeplink.ccswitch(_cfg(), app="codex")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(codex).query)
    assert query["configFormat"] == ["openai"]
    assert query["endpoint"] == ["https://hub.example.com/v1"]


def test_deepchat_payload_roundtrip() -> None:
    uri = deeplink.deepchat(_cfg())
    parsed = urllib.parse.urlparse(uri)
    # deepchat://provider/install → netloc=provider, path=/install
    assert parsed.scheme == "deepchat"
    assert parsed.netloc == "provider" and parsed.path == "/install"
    query = urllib.parse.parse_qs(parsed.query)
    assert query["v"] == ["1"]
    raw = query["data"][0]
    padded = raw + "=" * (-len(raw) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    assert payload["provider"]["baseUrl"] == "https://hub.example.com/v1"
    assert payload["provider"]["apiKey"] == "rht_secret"
    assert payload["provider"]["models"] == ["glm-5.2"]


def test_ama_and_aionui() -> None:
    ama = urllib.parse.urlparse(deeplink.ama(_cfg()))
    assert ama.scheme == "ama" and ama.netloc == "set-api-key"
    q = urllib.parse.parse_qs(ama.query)
    assert q["server"] == ["https://hub.example.com/v1"] and q["key"] == ["rht_secret"]

    aion = urllib.parse.urlparse(deeplink.aionui(_cfg()))
    assert aion.scheme == "aionui"
    q = urllib.parse.parse_qs(aion.query)
    assert q["baseUrl"] == ["https://hub.example.com/v1"]


def test_web_deeplinks_are_https() -> None:
    """Lobe / AI as Workspace 是网页应用，没有自定义协议，只能走 https 深链。"""
    for uri in (deeplink.lobe(_cfg()), deeplink.aiaw(_cfg())):
        assert uri.startswith("https://")


def test_special_characters_are_escaped() -> None:
    cfg = deeplink.Config(base_url="https://hub.example.com", api_key="k&e=y?z#1")
    uri = deeplink.ama(cfg)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)
    assert q["key"] == ["k&e=y?z#1"]           # 原样还原，没被截断


def test_unknown_client_raises() -> None:
    with pytest.raises(ValueError):
        deeplink.build(_cfg(), "unknown-app")


def test_all_links_covers_six_plus_manual() -> None:
    rows = deeplink.all_links(_cfg())
    clients = {r["client"] for r in rows}
    assert clients >= set(deeplink.CLIENTS)
    # 有 scheme 的给链接，没有的给字段
    for row in rows:
        if row["client"] in deeplink.MANUAL_CLIENTS:
            assert row["uri"] == "" and row.get("manual")
        else:
            assert row["uri"].startswith(("ccswitch://", "deepchat://", "aionui://",
                                          "ama://", "https://"))


def test_fluentread_has_no_uri_but_has_manual_fields() -> None:
    """流畅阅读没有 URL scheme：一键配置靠扩展注入页面脚本，不能编一个假协议。"""
    rows = deeplink.all_links(_cfg())
    fluent = next(r for r in rows if r["client"] == "fluentread")
    assert fluent["uri"] == ""
    assert fluent["manual"]["endpoint"] == "https://hub.example.com"   # 不带 /v1
    assert fluent["manual"]["api_key"] == "rht_secret"
    assert "没有 URL scheme" in fluent["note"]
    # 信标按 client 归属：权威标志在前
    assert fluent["beacons"][0] == "__fluentReadUserscriptBootstrapped"
    assert "__FLUENTREAD_ICON_DATA__" in fluent["beacons"]
    # 其它行的载荷里不该出现 FluentRead 的信标（否则前端会误判）
    for row in rows:
        if row["client"] != "fluentread":
            assert "beacons" not in row


def test_manual_endpoint_strips_v1_and_slash() -> None:
    cfg = deeplink.Config(base_url="https://hub.example.com/v1/", api_key="k")
    # 用户手填时可能把 /v1 也带进来；这里只去尾部斜杠，不去 /v1——
    # 站点根就该是根，带 /v1 的地址会让插件的"NewAPI 地址"多一层。
    assert deeplink.manual_fields(cfg)["endpoint"] == "https://hub.example.com/v1"
