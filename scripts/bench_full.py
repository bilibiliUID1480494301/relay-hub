"""性能实测：非流式吞吐、流式首字（TTFT）、直通 vs 普通路径。

严格说明：

* **客户端与网关同进程**（线程），因此绝对吞吐低于"独立进程压测"，
  但四种场景条件一致，**横向对比有效**。要绝对数字请用两台机器。
* 每个并发档位先跑 `--warmup` 次预热（丢弃），再计时；统计 p50/p95/p99。
* 上游是本地假上游（`tests/support.FakeUpstream`），因此"上游延迟"≈0，
  量到的是**网关自身开销**，不是端到端 LLM 延迟。

用法：
    python scripts/bench_full.py --mode nonstream --threads 1,8,16,32
    python scripts/bench_full.py --mode stream --threads 16
    python scripts/bench_full.py --mode compare --threads 16
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CHAT_BODY = json.dumps({
    "model": "glm-5.2",
    "max_tokens": 256,
    "messages": [{"role": "user", "content": "用一句话解释什么是缓存。"}],
}).encode()


def _stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {"n": 0, "p50": 0, "p95": 0, "p99": 0, "mean": 0}
    values = sorted(values)
    def q(ratio: float) -> float:
        idx = min(len(values) - 1, int(len(values) * ratio))
        return round(values[idx], 2)
    return {
        "n": len(values),
        "p50": q(0.50), "p95": q(0.95), "p99": q(0.99),
        "mean": round(statistics.fmean(values), 2),
    }


def _post_once(port: int, path: str, body: bytes, headers: dict[str, str],
               stream: bool, conn: "http.client.HTTPConnection | None" = None):
    """返回 (首字节毫秒, 完成毫秒, 连接)。

    连接由调用方按线程复用：每请求新建会在几十轮后耗尽 Windows 的 16384
    个临时端口（`WinError 10048`），表现为 RPS 突然掉到个位数。
    """
    if conn is None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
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


def run_load(port: int, threads: int, requests: int, *, path: str, body: bytes,
             headers: dict[str, str], stream: bool) -> dict[str, Any]:
    ttft: list[float] = []
    done: list[float] = []
    errors: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        for _ in range(requests):
            try:
                f, d, conn = _post_once(port, path, body, headers, stream, conn)
                with lock:
                    ttft.append(f)
                    done.append(d)
            except Exception as exc:  # noqa: BLE001
                with lock:
                    errors.append(f"{type(exc).__name__}: {exc}")
                try:
                    conn.close()
                except Exception:
                    pass
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        conn.close()

    started = time.perf_counter()
    pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    for th in pool:
        th.start()
    for th in pool:
        th.join()
    elapsed = time.perf_counter() - started
    total = len(done)
    return {
        "threads": threads,
        "requests": total,
        "errors": len(errors),
        "rps": round(total / elapsed, 1) if elapsed else 0,
        "ttft": _stats(ttft),
        "total": _stats(done),
        "error_sample": errors[:3],
    }


def env_info() -> dict[str, Any]:
    info = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "cpu": platform.processor() or "unknown",
    }
    try:
        import psutil
        info["ram_gb"] = round(psutil.virtual_memory().total / 2**30, 1)
        info["cpu_freq_mhz"] = round(psutil.cpu_freq().max or 0)
    except Exception:
        pass
    try:
        from relayhub import __version__ as relay_version
        info["relayhub"] = relay_version
    except Exception:
        pass
    try:
        import subprocess
        info["commit"] = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
    except Exception:
        pass
    return info


def _serve(router: Any, api_key: str | None, tokens: Any = None):
    from relayhub.gateway.service import RelayServer

    server = RelayServer(("127.0.0.1", 0), router, api_key=api_key,
                         event_delay=0.0, tokens=tokens)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def bench_nonstream(threads_list: list[int], requests: int, warmup: int) -> list[dict]:
    from relayhub.gateway.service import DemoRouter, demo_pool

    server = _serve(DemoRouter(demo_pool()), "k")
    port = server.server_address[1]
    headers = {"content-type": "application/json", "x-api-key": "k"}
    warm = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    for _ in range(warmup):
        _, _, warm = _post_once(port, "/v1/messages", CHAT_BODY, headers, False, warm)
    warm.close()
    out = []
    for threads in threads_list:
        out.append(run_load(port, threads, requests, path="/v1/messages",
                            body=CHAT_BODY, headers=headers, stream=False))
    server.shutdown()
    server.server_close()
    return out


def _fake_upstream():
    from tests.support import FakeUpstream

    up = FakeUpstream(protocol="anthropic")
    up.__enter__()
    return up


def _router_for(url: str):
    from relayhub.gateway.pool import PROTOCOL_ANTHROPIC, KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter

    key = UpstreamKey(
        key_id="up", label="fake", base_url=url, api_key="up_key",
        protocol=PROTOCOL_ANTHROPIC, models=("glm-5.2",),
        model_windows={"glm-5.2": 10_000_000},
    )
    return KeyPoolRouter(KeyPool([key]))


def bench_stream(threads: int, requests: int, warmup: int) -> dict:
    up = _fake_upstream()
    try:
        server = _serve(_router_for(up.base_url), "k")
        port = server.server_address[1]
        headers = {"content-type": "application/json", "x-api-key": "k",
                   "accept": "text/event-stream"}
        body = json.dumps({"model": "glm-5.2", "stream": True,
                           "max_tokens": 64,
                           "messages": [{"role": "user", "content": "hi"}]}).encode()
        warm = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        for _ in range(warmup):
            _, _, warm = _post_once(port, "/v1/messages", body, headers, True, warm)
        warm.close()
        result = run_load(port, threads, requests, path="/v1/messages",
                          body=body, headers=headers, stream=True)
        server.shutdown()
        server.server_close()
        return result
    finally:
        up.__exit__(None, None, None)


def bench_passthrough(threads: int, requests: int, warmup: int) -> dict:
    """直通 vs 普通路径：入口站 → 出口站（loopback）→ 假上游。"""
    import tempfile

    from relayhub.gateway import peer
    from relayhub.gateway.pool import PROTOCOL_PASSTHROUGH, KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter

    up = _fake_upstream()
    home = Path(tempfile.mkdtemp(prefix="bench-peer-"))
    os.environ["RELAYHUB_HOME"] = str(home)
    token = peer.new_token()
    peer.PeerStore(home / "peers.json").upsert(
        peer.Peer(peer_id="exit", url="", token=token)
    )

    exit_server = _serve(_router_for(up.base_url), "master-key")
    exit_url = f"http://127.0.0.1:{exit_server.server_address[1]}"

    entry_key = UpstreamKey(
        key_id="direct", label="direct", base_url=exit_url, api_key=token,
        protocol=PROTOCOL_PASSTHROUGH, models=("glm-5.2",),
    )
    entry = _serve(KeyPoolRouter(KeyPool([entry_key])), "k")
    port = entry.server_address[1]
    headers = {"content-type": "application/json", "x-api-key": "k",
               "accept": "text/event-stream"}
    body = json.dumps({"model": "glm-5.2", "stream": True, "max_tokens": 64,
                       "messages": [{"role": "user", "content": "hi"}]}).encode()
    try:
        warm = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        for _ in range(warmup):
            _, _, warm = _post_once(port, "/v1/messages", body, headers, True, warm)
        warm.close()
        return run_load(port, threads, requests, path="/v1/messages",
                        body=body, headers=headers, stream=True)
    finally:
        entry.shutdown(); entry.server_close()
        exit_server.shutdown(); exit_server.server_close()
        up.__exit__(None, None, None)


def bench_via_station(threads: int, requests: int, warmup: int, *, passthrough: bool) -> dict:
    """同跳数对照：入口站 → 出口站 → 假上游。

    passthrough=False 走出口站的公开接口（要翻译）；
    passthrough=True 走 /v1/_peer/forward（零翻译）。
    这才是"直通到底省不省"的公平比较——两者都是一跳。
    """
    import tempfile

    from relayhub.gateway import peer
    from relayhub.gateway.pool import PROTOCOL_ANTHROPIC, PROTOCOL_PASSTHROUGH, KeyPool, UpstreamKey
    from relayhub.gateway.router import KeyPoolRouter
    from relayhub.gateway.tokens import DownstreamToken, TokenStore, generate_token

    up = _fake_upstream()
    home = Path(tempfile.mkdtemp(prefix="bench-station-"))
    os.environ["RELAYHUB_HOME"] = str(home)
    token = peer.new_token()
    peer.PeerStore(home / "peers.json").upsert(
        peer.Peer(peer_id="exit", url="", token=token)
    )
    downstream = DownstreamToken(token_id="d", name="bench", token=generate_token(),
                                 allow_passthrough=True)
    store = TokenStore(home / "tokens.json")
    store.mutate(lambda pool: pool.add(downstream))

    exit_server = _serve(_router_for(up.base_url), "master-key", tokens=store)
    exit_url = f"http://127.0.0.1:{exit_server.server_address[1]}"

    if passthrough:
        key = UpstreamKey(key_id="k", label="direct", base_url=exit_url, api_key=token,
                          protocol=PROTOCOL_PASSTHROUGH, models=("glm-5.2",))
    else:
        key = UpstreamKey(key_id="k", label="via-public", base_url=exit_url,
                          api_key=downstream.token, protocol=PROTOCOL_ANTHROPIC,
                          models=("glm-5.2",))
    entry = _serve(KeyPoolRouter(KeyPool([key])), "k")
    port = entry.server_address[1]
    headers = {"content-type": "application/json", "x-api-key": "k",
               "accept": "text/event-stream"}
    body = json.dumps({"model": "glm-5.2", "stream": True, "max_tokens": 64,
                       "messages": [{"role": "user", "content": "hi"}]}).encode()
    try:
        warm = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        for _ in range(warmup):
            _, _, warm = _post_once(port, "/v1/messages", body, headers, True, warm)
        warm.close()
        return run_load(port, threads, requests, path="/v1/messages",
                        body=body, headers=headers, stream=True)
    finally:
        entry.shutdown(); entry.server_close()
        exit_server.shutdown(); exit_server.server_close()
        up.__exit__(None, None, None)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="bench_full")
    parser.add_argument("--mode", default="all",
                        choices=["nonstream", "stream", "passthrough", "compare", "all"])
    parser.add_argument("--threads", default="1,8,16,32")
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--json", default="", help="把结果写到这个文件")
    args = parser.parse_args(argv)

    threads_list = [int(x) for x in args.threads.split(",") if x.strip()]
    report: dict[str, Any] = {"env": env_info(), "conditions": {
        "client_and_gateway": "same process (threads)",
        "upstream": "local FakeUpstream (≈0 latency)",
        "requests_per_thread": args.requests,
        "warmup": args.warmup,
        "body": json.loads(CHAT_BODY.decode()),
    }}

    if args.mode in ("nonstream", "all"):
        report["nonstream"] = bench_nonstream(threads_list, args.requests, args.warmup)
    if args.mode in ("stream", "all"):
        report["stream_normal"] = bench_stream(max(threads_list), args.requests, args.warmup)
    if args.mode in ("compare", "all"):
        report["station_public"] = bench_via_station(max(threads_list), args.requests, args.warmup, passthrough=False)
        report["station_passthrough"] = bench_via_station(max(threads_list), args.requests, args.warmup, passthrough=True)
    if args.mode in ("passthrough", "all"):
        report["stream_passthrough"] = bench_passthrough(max(threads_list), args.requests, args.warmup)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
