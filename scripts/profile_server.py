"""只在服务端做 profile：客户端跑在子进程里，避免把压测代码算进来。

用法：python scripts/profile_server.py --n 500 --model glm-5.2
"""

from __future__ import annotations

import argparse
import cProfile
import io
import json
import pstats
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

CLIENT = r"""
import http.client, json, sys
port, n, model = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
body = json.dumps({"model": model, "max_tokens": 128,
                   "messages": [{"role": "user", "content": "hi"}]}).encode()
c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
for _ in range(n):
    c.request("POST", "/v1/messages", body=body,
              headers={"content-type": "application/json", "x-api-key": "k"})
    c.getresponse().read()
c.close()
"""


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="profile_server")
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--model", default="glm-5.2")
    ap.add_argument("--top", type=int, default=16)
    args = ap.parse_args(argv)

    from relayhub.gateway.service import DemoRouter, RelayServer, demo_pool

    server = RelayServer(("127.0.0.1", 0), DemoRouter(demo_pool()), api_key="k",
                         event_delay=0.0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    profiler = cProfile.Profile()
    profiler.enable()
    subprocess.run([sys.executable, "-c", CLIENT, str(port), str(args.n), args.model],
                   check=True)
    profiler.disable()
    server.shutdown()

    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream)
    stats.sort_stats("tottime").print_stats(args.top)
    text = stream.getvalue()
    # 只保留服务端相关的行（客户端在子进程里，本进程几乎只有 handler）
    print(text[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
