"""Realistic benign workload generator for Learning Mode and FPR testing.

Simulates normal HTTP GET/POST traffic through nginx -> Flask -> PostgreSQL.
"""

from __future__ import annotations

import argparse
import json
import random
import time
import urllib.error
import urllib.request


SAMPLE_ITEMS = ["sensor_alpha", "sensor_beta", "gateway_node", "edge_proxy", "metrics_job"]


def hit_endpoint(url: str, method: str = "GET", payload: dict | None = None) -> int:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        resp.read()
        return resp.status


def run_traffic(base_url: str, duration_sec: int, interval_sec: float) -> None:
    base = base_url.rstrip("/")
    deadline = time.time() + duration_sec
    ok = 0
    errors = 0

    print(f"[benign] Sending normal traffic to {base} for {duration_sec}s...")
    while time.time() < deadline:
        try:
            r = random.random()
            if r < 0.35:
                hit_endpoint(f"{base}/health", "GET")
            elif r < 0.75:
                hit_endpoint(f"{base}/items", "GET")
            else:
                item = f"{random.choice(SAMPLE_ITEMS)}_{random.randint(1, 500)}"
                hit_endpoint(f"{base}/items", "POST", {"name": item})
            ok += 1
        except (urllib.error.URLError, TimeoutError) as exc:
            errors += 1
            print(f"[benign][warn] Request failed: {exc}")
        time.sleep(interval_sec)

    print(f"[benign] Finished: ok={ok}, errors={errors}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate benign testbed traffic")
    parser.add_argument("--url", default="http://localhost:8080")
    parser.add_argument("--duration", type=int, default=120, help="Duration in seconds")
    parser.add_argument("--interval", type=float, default=0.5, help="Delay between requests")
    args = parser.parse_args()
    run_traffic(args.url, args.duration, args.interval)


if __name__ == "__main__":
    main()
