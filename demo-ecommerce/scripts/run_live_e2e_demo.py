"""
End-to-end live SRE verification runner for demo-ecommerce + Incident Response Agent.

Starts real OS `uvicorn` processes for:
- inventory-service (port 18004)
- payment-service   (port 18003)
- order-service     (port 18002)
- api-gateway       (port 18001)
- Local Prometheus/Loki HTTP scrape & log bridge (port 19090 / 13100) that
  scrapes live `/metrics` over HTTP and reads the real structured `.log` files
- Incident Response Agent FastAPI backend (port 18000, ADAPTER_MODE=integration)

Then runs the complete fault -> alert -> investigate -> policy -> approve ->
remediate -> verify lifecycle over real HTTP calls.

Use `--external` to target an already running Docker Compose stack on standard ports.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEMO_ROOT = REPO_ROOT / "demo-ecommerce"


def _parse_prom_exposition(text: str, service_label: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    """Parse real Prometheus exposition text lines scraped from `/metrics`."""
    parsed: dict[str, list[tuple[dict[str, str], float]]] = {}
    line_re = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?)$")
    lbl_re = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"')
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = line_re.match(line)
        if not m:
            continue
        name, lbl_raw, val_str = m.groups()
        labels = dict(lbl_re.findall(lbl_raw or ""))
        labels.setdefault("service", service_label)
        try:
            parsed.setdefault(name, []).append((labels, float(val_str)))
        except ValueError:
            continue
    return parsed


def _start_observability_bridge(service_urls: dict[str, str], log_dir: Path) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer]:
    """
    Lightweight local HTTP bridge implementing Prometheus `/api/v1/query` &
    `/api/v1/status/config` by scraping live demo `/metrics`, and Loki
    `/loki/api/v1/query_range` & `/ready` by reading real service JSON `.log` files.
    """

    class PromHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/api/v1/status/config":
                body = json.dumps({"status": "success", "data": {"yaml": "scrape_interval: 5s"}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if u.path == "/api/v1/query":
                q = parse_qs(u.query).get("query", [""])[0]
                m = re.match(r'^([a-zA-Z_][a-zA-Z0-9_]*)\{service="([^"]+)"\}$', q.strip())
                results: list[dict[str, Any]] = []
                if m:
                    metric_name, svc = m.groups()
                    target = service_urls.get(svc)
                    if target:
                        try:
                            resp = httpx.get(f"{target}/metrics", timeout=2.0, trust_env=False)
                            parsed = _parse_prom_exposition(resp.text, svc)
                            for lbls, val in parsed.get(metric_name, []):
                                if lbls.get("service") == svc:
                                    results.append({"metric": lbls, "value": [time.time(), str(val)]})
                                    break
                        except Exception:
                            results = []
                payload = json.dumps({"status": "success", "data": {"resultType": "vector", "result": results}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_response(404)
            self.end_headers()

    class LokiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/ready":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"ready"}')
                return

            if u.path == "/loki/api/v1/query_range":
                q = parse_qs(u.query).get("query", [""])[0]
                m = re.search(r'service="([^"]+)"', q)
                svc = m.group(1) if m else "payment-service"
                log_file = log_dir / f"{svc}.log"
                values: list[list[str]] = []
                if log_file.exists():
                    lines = log_file.read_text(encoding="utf-8", errors="ignore").splitlines()[-50:]
                    ts_ns = str(int(time.time() * 1e9))
                    for line in lines:
                        if line.strip():
                            values.append([ts_ns, line])
                payload = json.dumps(
                    {
                        "status": "success",
                        "data": {
                            "resultType": "streams",
                            "result": [{"stream": {"service": svc}, "values": values}],
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_response(404)
            self.end_headers()

    prom_srv = ThreadingHTTPServer(("127.0.0.1", 19090), PromHandler)
    loki_srv = ThreadingHTTPServer(("127.0.0.1", 13100), LokiHandler)
    threading.Thread(target=prom_srv.serve_forever, daemon=True).start()
    threading.Thread(target=loki_srv.serve_forever, daemon=True).start()
    return prom_srv, loki_srv


def _wait_healthy(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=1.5, trust_env=False)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"Service failed health readiness check at {url}")


def run_e2e(external: bool = False) -> dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="demo_e2e_"))
    log_dir = tmp_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    procs: list[subprocess.Popen[Any]] = []
    prom_srv = loki_srv = None

    if external:
        service_urls = {
            "api-gateway": "http://127.0.0.1:8001",
            "order-service": "http://127.0.0.1:8002",
            "payment-service": "http://127.0.0.1:8003",
            "inventory-service": "http://127.0.0.1:8004",
        }
        agent_url = "http://127.0.0.1:8000"
        prom_url = "http://127.0.0.1:9090"
        loki_url = "http://127.0.0.1:3100"
    else:
        service_urls = {
            "api-gateway": "http://127.0.0.1:18001",
            "order-service": "http://127.0.0.1:18002",
            "payment-service": "http://127.0.0.1:18003",
            "inventory-service": "http://127.0.0.1:18004",
        }
        agent_url = "http://127.0.0.1:18000"
        prom_url = "http://127.0.0.1:19090"
        loki_url = "http://127.0.0.1:13100"

    try:
        if not external:
            py = sys.executable
            demo_db_url = f"sqlite:///{(tmp_dir / 'demo_e2e.db').as_posix()}"
            agent_db_url = f"sqlite:///{(tmp_dir / 'agent_e2e.db').as_posix()}"

            base_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
            }
            common_demo_env = {
                **base_env,
                "NO_PROXY": "127.0.0.1,localhost",
                "PYTHONPATH": str(DEMO_ROOT),
                "DEMO_DATABASE_URL": demo_db_url,
                "DEMO_LOG_DIR": str(log_dir),
                "DEMO_CONTROL_TOKEN": "dev-demo-control-token",
                "INVENTORY_SERVICE_URL": service_urls["inventory-service"],
                "PAYMENT_SERVICE_URL": service_urls["payment-service"],
                "ORDER_SERVICE_URL": service_urls["order-service"],
            }

            for mod, port in [
                ("inventory_service.main:app", 18004),
                ("payment_service.main:app", 18003),
                ("order_service.main:app", 18002),
                ("api_gateway.main:app", 18001),
            ]:
                p = subprocess.Popen(
                    [py, "-m", "uvicorn", mod, "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                    cwd=str(DEMO_ROOT),
                    env=common_demo_env,
                )
                procs.append(p)

            for svc, u in service_urls.items():
                _wait_healthy(f"{u}/health")

            prom_srv, loki_srv = _start_observability_bridge(service_urls, log_dir)

            agent_env = {
                **base_env,
                "NO_PROXY": "127.0.0.1,localhost",
                "PYTHONPATH": str(REPO_ROOT),
                "ADAPTER_MODE": "integration",
                "DATABASE_URL": agent_db_url,
                "PROMETHEUS_URL": prom_url,
                "LOKI_URL": loki_url,
                "DEMO_CONTROL_TOKEN": "dev-demo-control-token",
                "API_GATEWAY_URL": service_urls["api-gateway"],
                "ORDER_SERVICE_URL": service_urls["order-service"],
                "PAYMENT_SERVICE_URL": service_urls["payment-service"],
                "INVENTORY_SERVICE_URL": service_urls["inventory-service"],
            }
            agent_proc = subprocess.Popen(
                [py, "-m", "uvicorn", "api.server:app", "--host", "127.0.0.1", "--port", "18000", "--log-level", "warning"],
                cwd=str(REPO_ROOT),
                env=agent_env,
            )
            procs.append(agent_proc)
            _wait_healthy(f"{agent_url}/health")

        headers_op = {"Authorization": "Bearer dev-operator-key"}
        headers_ctrl = {"Authorization": "Bearer dev-demo-control-token"}

        with httpx.Client(timeout=15.0, trust_env=False) as client:
            # 1. Baseline healthy traffic through api-gateway
            baseline_latencies: list[float] = []
            for _ in range(4):
                t0 = time.perf_counter()
                r = client.post(f"{service_urls['api-gateway']}/orders", json={"sku": "sku-laptop", "quantity": 1})
                assert r.status_code == 201, f"Baseline order failed: {r.text}"
                baseline_latencies.append((time.perf_counter() - t0) * 1000.0)

            baseline_prom = client.get(
                f"{prom_url}/api/v1/query",
                params={"query": 'p99_latency_ms{service="payment-service"}'},
            ).json()
            baseline_p99 = float(baseline_prom["data"]["result"][0]["value"][1])

            # 2. Inject controlled high_latency fault on payment-service
            inj = client.post(
                f"{service_urls['payment-service']}/admin/faults/enable",
                headers=headers_ctrl,
                json={"fault_type": "high_latency", "delay_ms": 950, "reason": "live-e2e-verification"},
            )
            assert inj.status_code == 200, inj.text

            # 3. Generate real faulty traffic
            fault_orders = []
            for _ in range(3):
                r = client.post(f"{service_urls['api-gateway']}/orders", json={"sku": "sku-headphones", "quantity": 1})
                assert r.status_code == 201
                fault_orders.append(r.json()["order_id"])

            # 4. Observe real spike via Prometheus API + real logs via Loki API
            breach_prom = client.get(
                f"{prom_url}/api/v1/query",
                params={"query": 'p99_latency_ms{service="payment-service"}'},
            ).json()
            breach_p99 = float(breach_prom["data"]["result"][0]["value"][1])
            assert breach_p99 > 500.0, f"Expected breach p99 > 500ms, got {breach_p99}"

            loki_resp = client.get(
                f"{loki_url}/loki/api/v1/query_range",
                params={"query": '{service="payment-service"}'},
            ).json()
            log_lines = [v[1] for s in loki_resp["data"]["result"] for v in s["values"]]
            assert any("PaymentProcessorLatency" in ln for ln in log_lines)

            # 5. Deliver Alertmanager v4 webhook payload to Incident Response Agent
            am_payload = {
                "receiver": "incident-response-agent",
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "DemoHighLatencyP99",
                            "service": "payment-service",
                            "metric": "p99_latency_ms",
                            "severity": "high",
                        },
                        "annotations": {
                            "summary": "Elevated p99 latency on payment-service",
                            "value": str(breach_p99),
                            "threshold": "500.0",
                        },
                        "fingerprint": f"e2e-{int(time.time())}",
                    }
                ],
                "auto_run": True,
            }
            wh_resp = client.post(
                f"{agent_url}/webhooks/alertmanager",
                headers=headers_op,
                json=am_payload,
            )
            assert wh_resp.status_code == 201, wh_resp.text
            wh_data = wh_resp.json()
            inc = wh_data["incidents"][0]
            incident_id = inc["id"]
            assert inc["status"] == "awaiting_approval", f"Expected awaiting_approval, got {inc['status']}"
            assert inc["chosen_action"]["action"] == "disable_fault"
            assert any("provenance:metrics=prometheus" in str(r) for r in (inc["diagnosis"] or {}).get("evidence_refs", []))

            # 6. Operator approves remediation via REST API
            app_resp = client.post(
                f"{agent_url}/incidents/{incident_id}/approve",
                headers=headers_op,
                json={"reason": "Approved live disable_fault for payment-service high_latency"},
            )
            assert app_resp.status_code == 200, app_resp.text
            resolved_inc = app_resp.json()
            assert resolved_inc["status"] == "resolved", f"Expected resolved after real verification, got {resolved_inc}"
            ver = resolved_inc["verification_result"]
            assert ver["mode"] == "integration"
            assert ver["source"] == "prometheus"
            assert ver["within_slo"] is True
            assert float(ver["value"]) <= 500.0

            # 7. Confirm payment-service fault state cleared & healthy post-remediation order
            faults_after = client.get(f"{service_urls['payment-service']}/admin/faults").json()
            assert faults_after["active_faults"] == []

            t0 = time.perf_counter()
            rec_order = client.post(f"{service_urls['api-gateway']}/orders", json={"sku": "sku-keyboard", "quantity": 1})
            assert rec_order.status_code == 201
            rec_ms = (time.perf_counter() - t0) * 1000.0

            return {
                "mode": "external" if external else "local_uvicorn_processes_with_prom_loki_bridge",
                "baseline_p99_ms": baseline_p99,
                "fault_breach_p99_ms": breach_p99,
                "post_remediation_p99_ms": ver["value"],
                "post_remediation_order_ms": round(rec_ms, 2),
                "incident_id": incident_id,
                "chosen_action": inc["chosen_action"],
                "final_status": resolved_inc["status"],
                "loki_log_count": len(log_lines),
                "evidence_refs": (inc.get("diagnosis") or {}).get("evidence_refs", []),
            }
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if prom_srv:
            prom_srv.shutdown()
        if loki_srv:
            loki_srv.shutdown()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run live E2E SRE workflow.")
    parser.add_argument("--external", action="store_true", help="Target already-running Compose services.")
    args = parser.parse_args()
    summary = run_e2e(external=args.external)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
