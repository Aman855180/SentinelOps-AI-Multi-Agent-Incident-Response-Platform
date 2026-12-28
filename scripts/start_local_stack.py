r"""
scripts/start_local_stack.py
----------------------------
Single-command local runner that launches the full monitored SRE stack on
Windows/Linux without requiring Docker Desktop:
1. demo-ecommerce microservices (`inventory-service:8004`, `payment-service:8003`,
   `order-service:8002`, `api-gateway:8001`) writing real JSON logs & `/metrics`.
2. Local Prometheus (`9090`), Loki (`3100`), and Alertmanager (`9093`) daemon
   evaluating `monitoring/prometheus/alert_rules.yml` against live `/metrics`
   and dispatching real Alertmanager webhooks on SLO breaches.
3. Incident Response Agent FastAPI backend (`8000`, `ADAPTER_MODE=integration`).
4. React Vite dashboard (`5173`) unless `--no-frontend` is passed.

Usage:
    .\.venv\Scripts\python.exe scripts\start_local_stack.py
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_ROOT = REPO_ROOT / "demo-ecommerce"


def _wait_ready(url: str, name: str, timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=1.5, trust_env=False)
            if r.status_code == 200:
                print(f"  [ok] {name:<26} -> {url}", flush=True)
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Service '{name}' did not become ready at {url}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the full local monitored SRE stack.")
    parser.add_argument("--no-frontend", action="store_true", help="Skip launching Vite dev server.")
    parser.add_argument("--llm-provider", default="", help="Optional LLM provider override (e.g. ollama, openai, anthropic).")
    parser.add_argument("--for-seconds", type=float, default=5.0, help="Alert rule sustain duration before firing webhook.")
    parser.add_argument("--smoke-test", action="store_true", help="Run automated fault->auto-alert->approve->verify smoke test then exit cleanly.")
    args = parser.parse_args()

    py = sys.executable
    if args.smoke_test:
        tmp_root = Path(tempfile.mkdtemp(prefix="sre_stack_smoke_"))
        log_dir = tmp_root / "logs"
        db_dir = tmp_root / "db"
        args.no_frontend = True
        args.for_seconds = min(args.for_seconds, 1.0)
    else:
        log_dir = REPO_ROOT / "logs" / "demo"
        db_dir = REPO_ROOT / ".local_data"
    log_dir.mkdir(parents=True, exist_ok=True)
    db_dir.mkdir(parents=True, exist_ok=True)

    # Strip ambient sandbox proxy vars for local loopback communication while preserving explicit LLM keys.
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    clean_env["NO_PROXY"] = "127.0.0.1,localhost"

    demo_env = {
        **clean_env,
        "PYTHONPATH": str(DEMO_ROOT),
        "DEMO_CONTROL_TOKEN": clean_env.get("DEMO_CONTROL_TOKEN", "dev-demo-control-token"),
        "DEMO_DATABASE_URL": clean_env.get("DEMO_DATABASE_URL", f"sqlite:///{(db_dir / 'demo_ecommerce.db').as_posix()}"),
        "DEMO_LOG_DIR": str(log_dir),
        "INVENTORY_SERVICE_URL": "http://127.0.0.1:8004",
        "PAYMENT_SERVICE_URL": "http://127.0.0.1:8003",
        "ORDER_SERVICE_URL": "http://127.0.0.1:8002",
    }

    agent_env = {
        **clean_env,
        "PYTHONPATH": str(REPO_ROOT),
        "ADAPTER_MODE": "integration",
        "APP_ENV": clean_env.get("APP_ENV", "development"),
        "DATABASE_URL": clean_env.get("DATABASE_URL", f"sqlite:///{(db_dir / 'incident_response.db').as_posix()}"),
        "PROMETHEUS_URL": "http://127.0.0.1:9090",
        "LOKI_URL": "http://127.0.0.1:3100",
        "ALERTMANAGER_URL": "http://127.0.0.1:9093",
        "API_GATEWAY_URL": "http://127.0.0.1:8001",
        "ORDER_SERVICE_URL": "http://127.0.0.1:8002",
        "PAYMENT_SERVICE_URL": "http://127.0.0.1:8003",
        "INVENTORY_SERVICE_URL": "http://127.0.0.1:8004",
        "DEMO_CONTROL_TOKEN": demo_env["DEMO_CONTROL_TOKEN"],
    }
    if args.llm_provider:
        agent_env["LLM_PROVIDER"] = args.llm_provider

    procs: list[subprocess.Popen[Any]] = []
    print("Starting local monitored SRE stack...", flush=True)
    try:
        for mod, port, name in [
            ("inventory_service.main:app", 8004, "inventory-service"),
            ("payment_service.main:app", 8003, "payment-service"),
            ("order_service.main:app", 8002, "order-service"),
            ("api_gateway.main:app", 8001, "api-gateway"),
        ]:
            p = subprocess.Popen(
                [py, "-m", "uvicorn", mod, "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                cwd=str(DEMO_ROOT),
                env=demo_env,
            )
            procs.append(p)
            _wait_ready(f"http://127.0.0.1:{port}/health", name)

        bridge_proc = subprocess.Popen(
            [
                py,
                str(REPO_ROOT / "monitoring" / "local_prometheus_bridge.py"),
                "--log-dir",
                str(log_dir),
                "--for-seconds",
                str(args.for_seconds),
            ],
            cwd=str(REPO_ROOT),
            env={**clean_env, "PYTHONPATH": str(REPO_ROOT)},
        )
        procs.append(bridge_proc)
        _wait_ready("http://127.0.0.1:9090/api/v1/status/config", "prometheus-bridge")
        _wait_ready("http://127.0.0.1:3100/ready", "loki-bridge")
        _wait_ready("http://127.0.0.1:9093/api/v2/status", "alertmanager-bridge")

        backend_proc = subprocess.Popen(
            [py, "-m", "uvicorn", "api.server:app", "--host", "127.0.0.1", "--port", "8000", "--log-level", "warning"],
            cwd=str(REPO_ROOT),
            env=agent_env,
        )
        procs.append(backend_proc)
        _wait_ready("http://127.0.0.1:8000/health", "incident-response-api")

        if not args.no_frontend:
            npm_cmd = shutil.which("npm.cmd") or shutil.which("npm")
            if npm_cmd:
                fe_proc = subprocess.Popen(
                    [npm_cmd, "run", "dev", "--", "--port", "5173"],
                    cwd=str(REPO_ROOT / "frontend"),
                    env=clean_env,
                )
                procs.append(fe_proc)
                _wait_ready("http://127.0.0.1:5173", "react-dashboard")
            else:
                print("  [warn] npm not found; skipping frontend dev server.", flush=True)

        if args.smoke_test:
            with httpx.Client(timeout=20.0, trust_env=False) as client:
                h = {"Authorization": "Bearer dev-operator-key"}
                mon = client.get("http://127.0.0.1:8000/demo/monitoring/status", headers=h).json()
                assert mon["prometheus"]["status"] == "connected", mon
                assert mon["loki"]["status"] == "connected", mon
                assert client.post(
                    "http://127.0.0.1:8000/demo/faults/enable",
                    headers=h,
                    json={"service": "payment-service", "fault_type": "high_latency", "delay_ms": 950},
                ).status_code == 200
                assert client.post(
                    "http://127.0.0.1:8000/demo/traffic/burst",
                    headers=h,
                    json={"requests": 5, "write_ratio": 1.0},
                ).status_code == 200
                inc = None
                for _ in range(30):
                    lst = client.get("http://127.0.0.1:8000/incidents", headers=h).json()
                    cand = [x for x in lst if x["service"] == "payment-service" and x["status"] == "awaiting_approval"]
                    if cand:
                        inc = cand[0]
                        break
                    time.sleep(0.5)
                assert inc is not None, "Automatic alert rule webhook did not fire."
                res = client.post(
                    f"http://127.0.0.1:8000/incidents/{inc['id']}/approve",
                    headers=h,
                    json={"reason": "stack smoke test approval"},
                ).json()
                assert res["status"] == "resolved", res
                logs = client.get("http://127.0.0.1:8000/demo/logs?service=payment-service", headers=h).json()
                assert logs["status"] == "connected" and len(logs["lines"]) > 0
                print(
                    "STACK_SMOKE_PASSED:",
                    json.dumps(
                        {
                            "incident_id": inc["id"],
                            "alert_id": inc["alert_id"],
                            "final_status": res["status"],
                            "verified_p99_ms": res["verification_result"]["value"],
                            "loki_log_count": len(logs["lines"]),
                        }
                    ),
                    flush=True,
                )
        else:
            print("\nStack is LIVE and ready:", flush=True)
            print("  React Dashboard: http://localhost:5173 (Demo Environment tab)", flush=True)
            print("  Backend API:     http://127.0.0.1:8000/docs", flush=True)
            print("  API Gateway:     http://127.0.0.1:8001/services/status", flush=True)
            print("  Prometheus API:  http://127.0.0.1:9090/api/v1/alerts", flush=True)
            print("  Loki API:        http://127.0.0.1:3100/ready", flush=True)
            print("\nPress Ctrl+C to stop all services cleanly.", flush=True)

            stop_evt = threading.Event()
            signal.signal(signal.SIGINT, lambda *_: stop_evt.set())
            signal.signal(signal.SIGTERM, lambda *_: stop_evt.set())
            while not stop_evt.is_set():
                for p in procs:
                    if p.poll() is not None:
                        raise RuntimeError(f"Child process exited unexpectedly (code={p.returncode})")
                stop_evt.wait(1.0)
    finally:
        print("\nShutting down local SRE stack...", flush=True)
        for p in reversed(procs):
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    main()
