"""
Real HTTP traffic generator for demo-ecommerce (`api-gateway`).

Usage:
    python demo-ecommerce/traffic_generator.py --requests 15 --gateway http://127.0.0.1:8001
"""

from __future__ import annotations

import argparse
import json
import random
import time
from typing import Any

import httpx

SKUS = ("sku-laptop", "sku-headphones", "sku-keyboard")


def generate_traffic(
    *,
    gateway_url: str = "http://127.0.0.1:8001",
    requests: int = 12,
    delay_ms: int = 50,
    write_ratio: float = 0.5,
) -> dict[str, Any]:
    base = gateway_url.rstrip("/")
    ok = 0
    errors = 0
    latencies: list[float] = []
    sample_errors: list[str] = []

    with httpx.Client(timeout=8.0, trust_env=False) as client:
        for i in range(requests):
            t0 = time.perf_counter()
            try:
                if random.random() < write_ratio:
                    sku = SKUS[i % len(SKUS)]
                    resp = client.post(f"{base}/orders", json={"sku": sku, "quantity": 1})
                else:
                    resp = client.get(f"{base}/inventory")
                lat_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(lat_ms)
                if resp.status_code < 400:
                    ok += 1
                else:
                    errors += 1
                    if len(sample_errors) < 5:
                        sample_errors.append(f"HTTP {resp.status_code}: {resp.text[:120]}")
            except Exception as exc:
                lat_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(lat_ms)
                errors += 1
                if len(sample_errors) < 5:
                    sample_errors.append(str(exc))

            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)

    lat_sorted = sorted(latencies)
    p99 = lat_sorted[min(len(lat_sorted) - 1, max(0, int(0.99 * len(lat_sorted))))] if lat_sorted else 0.0
    return {
        "gateway_url": base,
        "total_requests": requests,
        "succeeded": ok,
        "failed": errors,
        "error_rate_pct": round((errors / max(1, requests)) * 100.0, 2),
        "avg_latency_ms": round(sum(latencies) / max(1, len(latencies)), 2),
        "p99_latency_ms": round(p99, 2),
        "sample_errors": sample_errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Send real HTTP traffic to demo-ecommerce api-gateway.")
    parser.add_argument("--gateway", default="http://127.0.0.1:8001")
    parser.add_argument("--requests", type=int, default=12)
    parser.add_argument("--delay-ms", type=int, default=40)
    args = parser.parse_args()
    summary = generate_traffic(gateway_url=args.gateway, requests=args.requests, delay_ms=args.delay_ms)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
