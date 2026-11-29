"""文档体检：核对 docs/ 与 README 里引用的接口、开关、文件是否真的存在。

为什么需要：文档写的是"应该怎样"，代码写的是"实际怎样"，两者漂移时
用户会先骂文档，再骂项目。这个脚本把漂移变成 CI 可见的失败。

用法：
    python scripts/doc_audit.py            # 打印问题
    python scripts/doc_audit.py --strict   # 有问题时退出码 1（给 CI 用）
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def collect_routes() -> set[str]:
    """把代码里的路由还原成路径集合（兼容 [\"api\",\"x\"] 这种分段写法）。"""
    text = ""
    for name in ("admin.py", "service.py"):
        path = ROOT / "relayhub" / "gateway" / name
        if path.exists():
            text += path.read_text(encoding="utf-8")

    routes: set[str] = set()
    for first, second in re.findall(r'\["api",\s*"([a-z][a-z0-9_-]*)"(?:,\s*"([a-z][a-z0-9_-]*)")?\]', text):
        routes.add("/api/" + first + ("/" + second if second else ""))
    for literal in re.findall(r'"(/(?:v1|v1beta|api|public|panel)[A-Za-z0-9_/\-.:]*)"', text):
        routes.add(literal.rstrip("/"))
    return routes


def collect_flags() -> set[str]:
    text = ""
    for path in ROOT.rglob("*.py"):
        if any(part in {".git", "build", "dist"} for part in path.parts):
            continue
        try:
            text += path.read_text(encoding="utf-8")
        except OSError:
            continue
    flags = set(re.findall(r'add_argument\(\s*"(--[a-z][a-z0-9-]*)"', text))
    flags |= set(re.findall(r'"(RELAYHUB_[A-Z0-9_]+)"', text))
    return flags


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="doc_audit")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)

    routes = collect_routes()
    flags = collect_flags()

    docs = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "docs").glob("*.md")}
    readme = ROOT / "README.md"
    if readme.exists():
        docs["README.md"] = readme.read_text(encoding="utf-8")

    problems: list[str] = []

    for name, text in sorted(docs.items()):
        for ref in sorted(set(re.findall(r"`(/(?:v1|api|panel|public)[A-Za-z0-9_/{}\-.:*]*)`", text))):
            base = ref.split("?")[0].rstrip("/")
            if base.startswith("/v1beta/models") or "{" in base or "*" in base:
                continue
            if base == "/v1":                 # 仅作为 base_url 出现
                continue
            if base.startswith("/api/paas/"):  # 第三方上游示例（智谱），不属于本站路由
                continue
            if base == "/api/setup":          # new-api 的初始化接口，出现在对比章节
                continue
            if base not in routes:
                problems.append(f"{name}: 接口不存在 → {ref}")
        for ref in sorted(set(re.findall(r"`(--[a-z][a-z0-9-]+)`", text))):
            # `--panel:` 这类是 CSS 变量，不是命令行开关
            if f"{ref}:" in text:
                continue
            if ref in ("--help", "--version"):
                continue
            if ref not in flags:
                problems.append(f"{name}: 开关不存在 → {ref}")
        for ref in sorted(set(re.findall(r"`((?:docs|scripts|tools)/[A-Za-z0-9._-]+\.(?:md|py))`", text))):
            if not (ROOT / ref).exists():
                problems.append(f"{name}: 文件不存在 → {ref}")

    # 语气检查：文档不写第一人称、不暴露作者身份（见 docs/STYLE.md）
    banned = ("我（AI）", "我认为", "我以为", "我没有", "我建议", "我们", "我测", "我跑",
              "这一轮", "上一轮", "上一节", "先说结论", "刚才")
    for name, text in sorted(docs.items()):
        if name == "STYLE.md":   # 这份文件要列举反例，豁免
            continue
        for word in banned:
            if word in text:
                line = next((ln.strip()[:60] for ln in text.splitlines() if word in ln), "")
                problems.append(f"{name}: 出现第一人称「{word}」→ {line}")

    # 修辞检查：「不是 X，而是 Y」——只留 Y，读者不需要那半句
    import re as _re
    for name, text in sorted(docs.items()):
        if name == "STYLE.md":
            continue
        for match in _re.finditer("不是[^。]{0,24}而是", text):
            lineno = text[:match.start()].count(chr(10)) + 1
            problems.append(f"{name}:{lineno} 出现「不是…而是」句式 → 直接写结论")

    # 文档目录里每个文件都该在 README 的索引里出现
    index = docs.get("README.md", "")
    for path in sorted((ROOT / "docs").glob("*.md")):
        if path.name not in index:
            problems.append(f"README.md: 文档索引漏了 docs/{path.name}")

    if problems:
        print(f"发现 {len(problems)} 处问题：")
        for item in problems:
            print("  -", item)
        return 1 if args.strict else 0
    print(f"文档体检通过：{len(docs)} 份文档，接口 {len(routes)} 个，开关 {len(flags)} 个，无悬空引用")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
