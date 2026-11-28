"""对任意 OpenAI 兼容网关做同条件压测（用于和 new-api 等对比）。

为什么要单独一个脚本：`bench_full.py` 量的是"自带演示路由"的网关自身开销，
而 new-api 没有演示模式，必须给它一个真实（或假）上游。要让两边数字可比，
**必须同请求体、同并发、同连接复用策略、同上游**。

用法：
    # 1) 先起一个假上游（两个终端各跑一个网关时，上游可以共用）
    python scripts/fake_upstream.py --port 18080 --protocol openai

    # 2) 对某个网关压测
    python scripts/bench_external.py \
        --base http://127.0.0.1:3000 --key sk-xxx \
        --model gpt-4o-mini --threads 16 --requests 40

    # 3) relay-hub 也用同一命令测一遍，才有可比性
    python scripts/bench_external.py --base http://127.0.0.1:8799 --key rht_xxx \
        --model gpt-4o-mini --threads 16 --requests 40

输出与非流式/流式两组 p50/p95/p99 + RPS，格式与 bench_full.py 一致。
"""

from __future__ import annotations

import argparse
import http.client
import json
import statistics
import sys
import threading
import time
from urllib.parse import urlsplit


def _stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {"n": 0, "p50": 0, "p95": 0, "p99": 0, "mean": 0}
    values = sorted(values)
    def q(r: float) -> float:
        return round(values[min(len(values) - 1, int(len(values) * r))], 2)
    return {"n": len(values), "p50": q(.5), "p95": q(.95), "p99": q(.99),
            "mean": round(statistics.fmean(values), 2)}


def _once(host: str, port: int, path: str, body: bytes, headers: dict, stream: bool,
          conn=None):
    """一次请求。传入 conn 则复用（keep-alive），否则新建。

    必须复用：每次新建连接会在压测里迅速耗尽临时端口
    （实测 5 轮 16×40 后 WinError 10048）。
    """
    if conn is None:
        conn = http.client.HTTPConnection(host, port, timeout=120)
    started = time.perf_counter()
    conn.request("POST", path, body=body, headers=headers)
    resp = conn.getresponse()
    first = None
    if stream:
        while True:
            chunk = resp.read(1024)
            if not chunk:
                break
            if first is None:
                first = (time.perf_counter() - started) * 1000
    else:
        resp.read()
    done = (time.perf_counter() - started) * 1000
    return ((first if first is not None else done), done, conn)


def run(base: str, key: str, model: str, threads: int, requests: int,
        stream: bool, warmup: int, path: str) -> dict:
    parts = urlsplit(base)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "用一句话解释什么是缓存。"}],
        "max_tokens": 256,
    }
    if stream:
        payload["stream"] = True
    body = json.dumps(payload, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    if stream:
        headers["Accept"] = "text/event-stream"

    warm_conn = http.client.HTTPConnection(host, port, timeout=120)
    for _ in range(warmup):
        _, _, warm_conn = _once(host, port, path, body, headers, stream, warm_conn)
    warm_conn.close()

    done: list[float] = []
    ttft: list[float] = []
    errors: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        conn = http.client.HTTPConnection(host, port, timeout=120)
        for _ in range(requests):
            try:
                f, d, conn = _once(host, port, path, body, headers, stream, conn)
                with lock:
                    ttft.append(f); done.append(d)
            except Exception as exc:  # noqa: BLE001
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")
                try:
                    conn.close()
                except Exception:
                    pass
                conn = http.client.HTTPConnection(host, port, timeout=120)
        conn.close()

    started = time.perf_counter()
    pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    elapsed = time.perf_counter() - started
    return {
        "target": base, "threads": threads, "stream": stream,
        "requests": len(done), "errors": len(errors),
        "rps": round(len(done) / elapsed, 1) if elapsed else 0,
        "ttft": _stats(ttft), "total": _stats(done),
        "error_sample": errors[:3],
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bench_external")
    ap.add_argument("--base", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--threads", type=int, default=16)
    ap.add_argument("--requests", type=int, default=40)
    ap.add_argument("--warmup", type=int, default=5)
    ap.add_argument("--path", default="/v1/chat/completions")
    ap.add_argument("--stream", action="store_true")
    ap.add_argument("--json", default="")
    args = ap.parse_args(argv)

    report = run(args.base, args.key, args.model, args.threads, args.requests,
                 args.stream, args.warmup, args.path)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.json:
        from pathlib import Path
        Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
