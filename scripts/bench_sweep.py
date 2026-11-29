"""并发闸门与队列的扫参：确认当前默认值是否真的最优。

用法：
    python scripts/bench_sweep.py --threads 32 --requests 40

背景：`--max-concurrency` 与 `--queue-size` 曾经是瓶颈（4 → 16、5 → 512 都有实测收益）。
这个脚本用来回答"现在还需不需要继续调"，而不是凭感觉定值。
"""

from __future__ import annotations

import argparse
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from bench_external import run as bench  # noqa: E402


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, timeout: float = 25.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.4).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="bench_sweep")
    parser.add_argument("--threads", type=int, default=32)
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--reps", type=int, default=2)
    parser.add_argument("--concurrency", default="4,8,16,32")
    parser.add_argument("--queue", default="128,512")
    args = parser.parse_args(argv)

    home = tempfile.mkdtemp(prefix="sweep-")
    env = {**os.environ, "RELAYHUB_HOME": home, "TMP": home, "TEMP": home}
    rows = []
    for mc in (int(x) for x in args.concurrency.split(",")):
        for qs in (int(x) for x in args.queue.split(",")):
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-m", "relayhub.gateway", "serve",
                 "--port", str(port), "--api-key", "k", "--no-request-log",
                 "--ip-rpm", "0", "--max-concurrency", str(mc), "--queue-size", str(qs)],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if not wait_port(port):
                proc.kill()
                print(f"max_concurrency={mc} queue={qs}: 启动失败")
                continue
            rps = [
                bench(f"http://127.0.0.1:{port}", "k", "glm-5.2", args.threads,
                      args.requests, False, 5, "/v1/messages")["rps"]
                for _ in range(args.reps)
            ]
            proc.terminate()
            proc.wait(timeout=10)
            median = statistics.median(rps)
            rows.append((mc, qs, median))
            print(f"max_concurrency={mc:>2} queue={qs:>3}  {args.threads}线程 RPS "
                  f"{median:>7.1f}  {[round(x) for x in rps]}")

    if rows:
        best = max(rows, key=lambda r: r[2])
        spread = max(r[2] for r in rows) - min(r[2] for r in rows)
        print(f"\n最优 {best[0]}/{best[1]} → {best[2]:.0f} RPS；极差 {spread:.0f} RPS "
              f"({spread / best[2] * 100:.0f}%)")
        if spread / best[2] < 0.12:
            print("极差 < 12%：各档差异在噪声内，**没有继续调参的空间**，"
                  "下一步只能改结构（见 docs/PERF.md）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
