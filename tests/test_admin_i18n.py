"""管理面 i18n：中文字典全量覆盖静态文本/属性，且每个页签都有翻译。"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser

from relayhub.gateway import admin as admin_mod

CJK = re.compile(r"[\u4e00-\u9fff]")
WS = re.compile(r"\s+")
# JSON 风格的键值对；值里可能有转义引号，故用「非引号或转义序列」匹配。
PAIR = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"')


def _norm(text: str) -> str:
    return WS.sub(" ", text).strip()


def _dict_block() -> str:
    html = admin_mod.PAGE_HTML
    start = html.index("var DICT = {")
    end = html.index("};", start)
    return html[start:end]


def _dict_pairs() -> list[tuple[str, str]]:
    """DICT 是 JSON 形态的字面量：解码转义，否则含反斜杠/引号的键对不上。"""
    out: list[tuple[str, str]] = []
    for key, value in PAIR.findall(_dict_block()):
        try:
            out.append((json.loads('"' + key + '"'), json.loads('"' + value + '"')))
        except ValueError:
            out.append((key, value))
    return out


class _PageScanner(HTMLParser):
    """按浏览器同理收集可见文本节点与可译属性（脚本/样式除外）。"""

    ATTRS = ("placeholder", "title", "aria-label", "alt")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.texts: list[str] = []
        self.attrs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        for name, value in attrs:
            if name in self.ATTRS and value:
                self.attrs.append(_norm(value))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.texts.append(_norm(data))


def test_dictionary_has_enough_entries():
    pairs = _dict_pairs()
    assert len(pairs) >= 600, f"字典只有 {len(pairs)} 条，覆盖不足"


def test_every_key_has_non_cjk_english_value():
    bad = [k for k, v in _dict_pairs() if not v.strip() or CJK.search(v)]
    assert not bad, f"这些键没有真正的英文翻译：{bad[:5]}"


def test_every_tab_label_is_translated():
    html = admin_mod.PAGE_HTML
    labels = re.findall(r'<button data-tab="[a-z]+">([^<]+)</button>', html)
    keys = {k for k, _ in _dict_pairs()}
    missing = [label for label in labels if label not in keys]
    assert not missing, f"页签缺翻译：{missing}"


def test_all_static_text_and_attributes_are_translated():
    """静态页面里出现的每一段中文（含被内联标签打断的片段）和可译属性都必须有词条。

    以前只查了页签标签，结果 EN 模式下大半个页面仍是中文；这条钉死全覆盖。
    """
    scanner = _PageScanner()
    scanner.feed(admin_mod.PAGE_HTML)
    keys = {k for k, _ in _dict_pairs()}
    missing = sorted({x for x in scanner.texts if CJK.search(x) and x not in keys})
    missing += sorted({x for x in scanner.attrs if CJK.search(x) and x not in keys})
    assert not missing, f"EN 模式会漏翻 {len(missing)} 处：{missing[:8]}"


def test_language_choice_persists_across_reload():
    html = admin_mod.PAGE_HTML
    assert "localStorage.getItem('rh_lang')" in html
    assert "localStorage.setItem('rh_lang'" in html
    # 也支持 ?lang=en|zh 深链（截图/分享/验证用）
    assert "URLSearchParams(location.search).get('lang')" in html


def test_engine_translates_attributes_and_dynamic_dom():
    """翻译引擎不只 walk 静态文本：属性、动态渲染的 DOM 与原生弹窗也要翻。"""
    html = admin_mod.PAGE_HTML
    for marker in ("function translateAttr", "MutationObserver", "function phraseLookup",
                   "window.RH_T", "window.confirm = function", "window.alert = function",
                   "applyTitle"):
        assert marker in html, f"翻译引擎缺 {marker}"


def test_sidebar_nav_and_status_dots_present():
    """布局：左侧竖排导航 + 每项状态灯 + 窄屏折叠。"""
    html = admin_mod.PAGE_HTML
    assert "grid-template-columns:200px minmax(0,1fr)" in html
    assert "#tabs button.active{background:var(--accent-soft)" in html
    assert "function navDots" in html and "setInterval(navDots" in html
    assert "@media(max-width:820px)" in html


def test_migrate_tab_lives_in_desktop_console_not_web():
    """迁移是运维动作，属于 Rust 管理端；网页端只保留只读能力。"""
    html = admin_mod.PAGE_HTML
    assert 'data-tab="migrate"' not in html
    assert 'id="pane-migrate"' not in html
    assert "mg-export" not in html          # 不能留下悬空的 DOM 引用
