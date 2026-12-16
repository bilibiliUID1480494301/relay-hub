# -*- coding: utf-8 -*-
"""管理面 UI 结构回归：CSS 单份主题、导航分组、主内容优先、细节修复。

只断言结构不变量（不做像素对比），防止后续补丁把界面重新堆乱。
"""
from __future__ import annotations

import re

from relayhub.gateway import admin as admin_mod

HTML = admin_mod.PAGE_HTML


def _style() -> str:
    i = HTML.index("<style>")
    return HTML[i:HTML.index("</style>", i)]


def test_single_theme_block():
    """主题变量只有一套（浅色 + 深色媒体查询），不再有覆盖层重复定义。"""
    css = _style()
    assert css.count(":root{") == 2, f":root 块数量异常：{css.count(':root{')}"
    assert css.count("--accent:#2563eb") == 1
    assert "--bg:#F7F6F3" not in css  # 旧配色已清掉


def test_sidebar_grouped_and_ordered():
    nav = re.search(r'<nav class="tabs" id="tabs">.*?</nav>', HTML, re.S).group(0)
    assert '<span class="gap">' not in nav
    groups = re.findall(r'<div class="nav-group">([^<]+)</div>', nav)
    assert groups == ["接入", "用户与计费", "系统"]
    order = re.findall(r'data-tab="([a-z]+)"', nav)
    assert order[:5] == ["pool", "models", "tokens", "policy", "clients"]
    assert order.index("users") < order.index("extern") < order.index("requests")
    assert order.index("audit") == len(order) - 1


def test_pool_primary_content_first_and_settings_collapsed():
    seg = HTML[HTML.index('id="pane-pool"'):HTML.index('id="pane-tokens"')]
    assert seg.index("<h2>渠道</h2>") < seg.index("添加渠道") < seg.index('id="pool-adv"')
    details = seg[seg.index('<details class="panel" id="pool-adv"'):]
    assert "<summary>站点设置</summary>" in details
    for h in ("<h3>站点</h3>", "<h3>调度与熔断</h3>", "<h3>全站公告</h3>"):
        assert h in details, h


def test_users_order_and_billing_collapsed():
    seg = HTML[HTML.index('id="pane-users"'):HTML.index('id="pane-extern"')]
    assert (seg.index("<h2>用户</h2>") < seg.index("<h2>添加用户</h2>")
            < seg.index("<h2>兑换码</h2>") < seg.index('id="u-billing"'))
    assert "<summary>计费规则</summary>" in seg


def test_tokens_filter_is_toolbar_not_inline_hint():
    seg = HTML[HTML.index('id="pane-tokens"'):HTML.index('id="pane-users"')]
    toolbar = seg[seg.index('<div class="row toolbar">'):seg.index("</div>", seg.index("row toolbar"))]
    for fid in ("t-filter", "t-filter-q"):
        assert fid in toolbar, fid
    assert "筛选：" not in seg
    # 重复 style 属性已修
    assert 'style="display:none" class="panel" style="margin-top:12px"' not in seg


def test_misc_ui_fixes():
    css = _style()
    assert ".muted{color:var(--muted)}" in css
    assert ".t-err" in css
    assert "select[multiple]{" in css
    assert ".field-inline{" in css
    assert "#toast{grid-column:1/-1" in css
    # 默认页签与 HTML active 一致
    assert "else switchTab('pool')" in HTML
    # 复选框 label 统一用 .check，不再硬编码颜色
    assert "color:#b45309" not in HTML
    assert '<label class="check warn-text">' in HTML
    # i18n 字典覆盖新增分组/标题（键值间可能有空白，按正则匹配）
    for key, val in (("接入", "Access"), ("用户与计费", "Users & Billing"),
                     ("站点设置", "Site Settings")):
        assert re.search(r'"%s"\s*:\s*"%s"' % (re.escape(key), re.escape(val)), HTML), key
