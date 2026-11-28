"""内存与 CPU 实测：网关跑在**独立进程**里，压测端在本进程。

为什么必须分进程：同进程压测时客户端线程的内存混在一起，RSS 无法归因；
而且 GIL 会把两边的 CPU 算在一起。分进程后 `psutil` 只统计网关本身。

用法：
    python scripts/bench_mem.py --threads 16 --requests 40
    python scripts/bench_mem.py --threads 16 --requests 40 --stream
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import psutil  # noqa: E402

from bench_external import run as run_load  # noqa: E402


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="bench_mem")
    parser.add_argument("--threads", type=int, default=16)
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--stream", action="store_true")
    parser.add_argument("--json", default="")
    args = parser.parse_args(argv)

    port = free_port()
    home = Path(tempfile.mkdtemp(prefix="bench-mem-"))
    env = {**os.environ, "RELAYHUB_HOME": str(home)}
    cmd = [sys.executable, "-m", "relayhub.gateway", "serve",
           "--port", str(port), "--api-key", "bench", "--event-delay", "0"]
    proc = subprocess.Popen(cmd, cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    handle = psutil.Process(proc.pid)
    try:
        if not wait_port(port):
            print("网关没起来", file=sys.stderr)
            return 2
        time.sleep(1.0)
        handle.cpu_percent(None)                     # 重置计数器
        baseline = handle.memory_info().rss

        peak = {"rss": baseline}
        stop = threading.Event()

        def sample() -> None:
            while not stop.is_set():
                try:
                    rss = handle.memory_info().rss
                    peak["rss"] = max(peak["rss"], rss)
                except psutil.Error:
                    return
                time.sleep(0.05)

        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        started = time.perf_counter()
        result = run_load(f"http://127.0.0.1:{port}", "bench", "glm-5.2",
                          args.threads, args.requests, args.stream, 5, "/v1/messages")
        elapsed = time.perf_counter() - started
        stop.set()
        sampler.join(timeout=1)

        cpu_pct = handle.cpu_percent(None)           # 自上次调用以来的占用
        after = handle.memory_info().rss

        report = {
            "process": "relayhub.gateway serve (subprocess)",
            "threads": args.threads,
            "stream": args.stream,
            "load": result,
            "wall_seconds": round(elapsed, 2),
            "rss_mb": {
                "baseline": round(baseline / 2**20, 1),
                "peak": round(peak["rss"] / 2**20, 1),
                "after": round(after / 2**20, 1),
            },
            "cpu_percent_avg": round(cpu_pct, 1),
            "threads_peak": handle.num_threads(),
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if args.json:
            Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
