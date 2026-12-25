# -*- coding: utf-8 -*-
"""0.4.0 新功能测试：TOIP 扫码登记 API + 公网面板外观（背景）。

管理台两个新面：
  * GET /api/toip/otpauth —— 管理员主动索取 otpauth 登记二维码（种子敏感，
    每次下发必须留审计）；未装 qr 扩展时降级只回 URI。
  * GET/POST /api/webui   —— 公网面板背景的自定义与白名单校验（校验不过
    就是 CSS 注入，必须 400）。
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pytest
from tests.test_toip import admin_console, get, post, managed_home  # noqa: F401
from tests.support import FakeUpstream, make_key

PLUGIN = "dsh-relayhub-bridge"


# -- /api/toip/otpauth -------------------------------------------------------


def test_otpauth_returns_uri_when_station_exists(tmp_path: Path) -> None:
    with managed_home(tmp_path) as home:
        from relayhub.gateway import toip

        toip.save_station(home / "toip.json", toip.StationIdentity.create(name="lab-hub"))
        with admin_console(home) as base:
            status, payload = get(base, "/api/toip/otpauth")
            assert status == 200, payload
            assert payload["enabled"] is True
            assert payload["otpauth"].startswith("otpauth://totp/relayhub:lab-hub")
            assert "secret=" in payload["otpauth"]
            # 测试环境一般没装 qrcode —— qr=False 是合法降级，不装也必须能用
            assert payload.get("qr") in (True, False)
            if payload.get("qr"):
                assert payload["png"].startswith("data:image/png;base64,")


def test_otpauth_reports_disabled_without_station(tmp_path: Path) -> None:
    with managed_home(tmp_path) as home:
        with admin_console(home) as base:
            status, payload = get(base, "/api/toip/otpauth")
            assert status == 200, payload
            assert payload == {"enabled": False}


def test_otpauth_reveal_is_audited(tmp_path: Path) -> None:
    """种子外泄可追溯：每次下发 otpauth 都必须落一条审计。"""
    with managed_home(tmp_path) as home:
        from relayhub.gateway import audit, toip

        toip.save_station(home / "toip.json", toip.StationIdentity.create(name="lab-hub"))
        with admin_console(home) as base:
            get(base, "/api/toip/otpauth")
            events = [e["event"] for e in audit.tail(home / "audit.jsonl", limit=50)]
            assert "toip.otpauth_revealed" in events


# -- /api/webui + /panel 注入 -------------------------------------------------


@contextmanager
def relay_panel():
    """起一个只服务 /panel 的中转站（DemoRouter，无真实上游）。"""
    from relayhub.gateway.service import DemoRouter, RelayServer, demo_router

    server = RelayServer(("127.0.0.1", 0), demo_router(), api_key="rh_test", event_delay=0.0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _panel_html(base: str) -> str:
    with urllib.request.urlopen(f"{base}/panel", timeout=10) as response:
        return response.read().decode("utf-8")


def test_webui_roundtrip_and_panel_injection(tmp_path: Path) -> None:
    with managed_home(tmp_path) as home:
        with admin_console(home) as base:
            status, payload = post(base, "/api/webui", {"bg_color": "#1B2A4A", "bg_image": ""})
            assert status == 200, payload
            status, payload = get(base, "/api/webui")
            assert status == 200, payload
            assert payload["bg_color"] == "#1B2A4A"
            assert payload["bg_image"] == ""

        with relay_panel() as panel:
            html = _panel_html(panel)
            assert "background-color:#1B2A4A;" in html


def test_webui_rejects_css_injection(tmp_path: Path) -> None:
    """色值/URL 校验不过必须 400 —— 这两个字段会被拼进面板 <style>。"""
    with managed_home(tmp_path) as home:
        with admin_console(home) as base:
            for body in (
                {"bg_color": "red; } body{display:none", "bg_image": ""},
                {"bg_color": "#123456", "bg_image": 'https://x/y" onerror="alert(1)'},
                {"bg_color": "#123456", "bg_image": "javascript:alert(1)"},
            ):
                status, _ = post(base, "/api/webui", body)
                assert status == 400, body


def test_panel_without_config_uses_default_bg(tmp_path: Path) -> None:
    with managed_home(tmp_path) as home:
        with relay_panel() as panel:
            html = _panel_html(panel)
            assert "background:#F7F6F3;" in html
            assert "__THEME_BG__" not in html


def test_wallpaper_opacity_clamped_and_emits_fade_layer() -> None:
    """透明度：越界被夹住；<1 时输出只压背景的 ::after 层（不压内容）。"""
    from relayhub.gateway import wallpaper

    assert wallpaper.normalize({"bg_opacity": 0}).get("opacity") == 0.05
    assert wallpaper.normalize({"bg_opacity": 5}).get("opacity") == 1.0
    assert wallpaper.normalize({"bg_opacity": "bad"}).get("opacity") == 1.0
    assert wallpaper.normalize({"bg_opacity": 0.4}).get("opacity") == 0.4

    cfg = {"bg_image": "https://example.com/a.jpg", "bg_opacity": 0.4}
    css = wallpaper.body_css(cfg)
    assert "background-image:url('https://example.com/a.jpg')" in css
    assert css.startswith("body{")
    assert "body::after" in css and "opacity:0.6" in css
    assert "}body::after{" in css and "center;body::after" not in css
    assert "z-index:-1" in css          # 必须在内容层之下

    # 不透明度 1 时不加淡出层（少一层合成）
    full = wallpaper.body_css({"bg_image": "https://example.com/a.jpg", "bg_opacity": 1})
    assert "body::after" not in full


def test_wallpaper_modes_roundtrip_and_validation(tmp_path: Path) -> None:
    """轮换/API 模式：正常保存能回读；缺素材或地址非法要 400。"""
    with managed_home(tmp_path) as home:
        with admin_console(home) as base:
            # 轮换至少两张
            status, payload = post(base, "/api/webui", {
                "bg_mode": "rotate",
                "bg_images": ["https://a.example/1.jpg"],
                "bg_rotate_seconds": 30,
            })
            assert status == 400, payload

            # 正常轮换
            status, payload = post(base, "/api/webui", {
                "bg_mode": "rotate",
                "bg_images": ["https://a.example/1.jpg", "https://a.example/2.jpg"],
                "bg_rotate_seconds": 30,
                "bg_opacity": 0.7,
            })
            assert status == 200, payload
            state = payload
            assert state["bg_mode"] == "rotate"
            assert len(state["bg_images"]) == 2
            assert state["bg_rotate_seconds"] == 30
            assert state["bg_opacity"] == 0.7

            # API 模式：必须是 https
            status, payload = post(base, "/api/webui", {
                "bg_mode": "api", "bg_api_url": "http://a.example/pick",
            })
            assert status == 400, payload

            status, payload = post(base, "/api/webui", {
                "bg_mode": "api", "bg_api_url": "https://a.example/pick",
            })
            assert status == 200, payload
            assert payload["bg_mode"] == "api"
            assert payload["bg_api_url"] == "https://a.example/pick"

def test_webui_mobile_background_roundtrip_and_validation(tmp_path: Path) -> None:
    """移动端背景图：存得下、读得回、面板窄屏媒体查询生效、非法地址 400。"""
    with managed_home(tmp_path) as home:
        with admin_console(home) as base:
            status, payload = post(base, "/api/webui", {
                "bg_color": "#101820",
                "bg_image": "https://cdn.example/d.webp",
                "bg_image_mobile": "https://cdn.example/m.webp",
            })
            assert status == 200, payload
            status, payload = get(base, "/api/webui")
            assert status == 200, payload
            assert payload["bg_image_mobile"] == "https://cdn.example/m.webp"
            for bad in ("javascript:alert(1)", 'https://x/y" onerror=alert(1)',
                        "https://x/y z.webp"):
                status, _ = post(base, "/api/webui", {"bg_image_mobile": bad})
                assert status == 400, bad
        with relay_panel() as panel:
            html = _panel_html(panel)
            assert "https://cdn.example/d.webp" in html
            assert "@media (max-width:768px)" in html
            assert "https://cdn.example/m.webp" in html
            # 移动端媒体查询必须在独立的 <style> 里：嵌在 body{} 声明块里会整条失效
            assert "<style id=\"rh-wallpaper-mobile\">@media (max-width:768px){body{background-image:none !important}body::before{" in html
            assert "url('https://cdn.example/m.webp') !important" in html
            assert "https://cdn.example/d.webp');@media" not in html


def test_public_assets_route_serves_images_and_blocks_traversal() -> None:
    """公开 /assets/：白名单图片可读；目录穿越/其它后缀一律 404。"""
    assets = Path(__file__).resolve().parent.parent / "assets"
    with relay_panel() as panel:
        for bad in ("/assets/../relayhub/gateway/service.py",
                    "/assets/%2e%2e/README.md", "/assets/x.py", "/assets/nope.webp"):
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(panel + bad, timeout=10)
            assert exc.value.code == 404, bad
        if (assets / "tianyi-desktop.webp").is_file():
            with urllib.request.urlopen(panel + "/assets/tianyi-desktop.webp", timeout=10) as resp:
                assert resp.status == 200
                assert resp.headers.get("Content-Type") == "image/webp"
                assert len(resp.read()) > 1024

def test_embedded_admin_login_and_console_get_wallpaper(tmp_path: Path) -> None:
    """嵌入式管理面（/_admin）：登录页与控制台都要套上同一份壁纸（含移动端图）。

    历史坑：RelayHandler 重写了 _send_html（为 /_admin 挂载重写 JS 路径），
    但没套 AdminHandler 的壁纸注入 → 线上用 --admin-token 时控制台/登录页
    一直没有背景，只有用户面板有。
    """
    from relayhub.gateway.service import RelayServer, demo_router

    with managed_home(tmp_path) as home:
        (home / "webui.json").write_text(json.dumps({
            "bg_image": "https://cdn.example/d.webp",
            "bg_image_mobile": "https://cdn.example/m.webp",
            "bg_mode": "static",
            "bg_fit": "cover",
            "bg_opacity": 0.9,
        }, ensure_ascii=False), encoding="utf-8")
        server = RelayServer(
            ("127.0.0.1", 0), demo_router(), api_key="rh_test", event_delay=0.0,
            request_log=tmp_path / "requests.jsonl", plugin_log_home=home,
        )
        server.admin_enabled = True
        server.admin_token = "admintok"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with urllib.request.urlopen(base + "/_admin/", timeout=10) as resp:
                login_html = resp.read().decode("utf-8")
            assert "rh-wallpaper" in login_html
            assert "https://cdn.example/d.webp" in login_html
            assert "https://cdn.example/m.webp" in login_html
            # 注入的 CSS 必须是合法结构：body{...} 先闭合，再跟 body::after / @media
            assert "body{background-image:url('https://cdn.example/d.webp');" in login_html
            assert "}body::after{" in login_html
            assert "center;body::after" not in login_html
            assert "}@media (max-width:768px)" in login_html
            request = urllib.request.Request(
                base + "/_admin/", headers={"X-Admin-Token": "admintok"}
            )
            with urllib.request.urlopen(request, timeout=10) as resp:
                page_html = resp.read().decode("utf-8")
            assert "rh-wallpaper" in page_html
            assert "https://cdn.example/m.webp" in page_html
            assert "@media (max-width:768px)" in page_html
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
