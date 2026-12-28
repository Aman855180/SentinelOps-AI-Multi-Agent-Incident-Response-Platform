"""Phase 8 integration & contract tests for demo-ecommerce and live Agent integration."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest
import yaml  # type: ignore[import-untyped]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_ROOT = REPO_ROOT / "demo-ecommerce"
if str(DEMO_ROOT) not in sys.path:
    sys.path.insert(0, str(DEMO_ROOT))

from adapters.base import AdapterError, IntegrationNotConfiguredError  # noqa: E402
from adapters.infrastructure import DisableFaultInput  # noqa: E402
from adapters.observability import LokiAdapter, PrometheusAdapter, QueryLogsInput, QueryMetricsInput  # noqa: E402
from api.app import create_app  # noqa: E402
from common.database import DemoDatabase  # noqa: E402
from api_gateway.main import create_api_gateway_app  # noqa: E402
from inventory_service.main import create_inventory_app  # noqa: E402
from order_service.main import create_order_app  # noqa: E402
from payment_service.main import create_payment_app  # noqa: E402
from policy import PolicyConfig  # noqa: E402
from schemas import DecisionOutput  # noqa: E402


def _make_demo_mesh(tmp_path: Path):
    """Build 4 real FastAPI demo services wired over ASGI transport for fast deterministic testing."""
    db = DemoDatabase(database_url=f"sqlite:///{(tmp_path / 'demo.db').as_posix()}")
    inv_app = create_inventory_app(database=db)
    pay_app = create_payment_app()

    # Route order-service HTTP calls directly into inventory & payment ASGI apps cleanly.
    class MultiASGI(httpx.AsyncBaseTransport):
        def __init__(self, routes: dict[str, Any]):
            self.transports = {host: httpx.ASGITransport(app=app) for host, app in routes.items()}

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            key = f"{request.url.scheme}://{request.url.host}:{request.url.port}"
            transport = self.transports[key]
            return await transport.handle_async_request(request)

    mesh_transport = MultiASGI(
        {
            "http://inventory:8004": inv_app,
            "http://payment:8003": pay_app,
        }
    )
    order_client = httpx.AsyncClient(transport=mesh_transport)
    ord_app = create_order_app(
        database=db,
        inventory_url="http://inventory:8004",
        payment_url="http://payment:8003",
        http_client=order_client,
    )

    gw_transport = MultiASGI(
        {
            "http://order:8002": ord_app,
            "http://inventory:8004": inv_app,
            "http://payment:8003": pay_app,
        }
    )
    gw_client = httpx.AsyncClient(transport=gw_transport)
    gw_app = create_api_gateway_app(
        order_url="http://order:8002",
        inventory_url="http://inventory:8004",
        payment_url="http://payment:8003",
        http_client=gw_client,
    )
    return gw_app, ord_app, pay_app, inv_app


def test_demo_services_endpoints_metrics_and_db_persistence(tmp_path: Path):
    gw_app, _, pay_app, _ = _make_demo_mesh(tmp_path)
    gw_client = TestClient(gw_app)
    pay_client = TestClient(pay_app)

    assert gw_client.get("/health").status_code == 200
    inv = gw_client.get("/inventory")
    assert inv.status_code == 200
    assert any(item["sku"] == "sku-laptop" for item in inv.json()["items"])

    created = gw_client.post("/orders", json={"sku": "sku-laptop", "quantity": 2})
    assert created.status_code == 201
    order_id = created.json()["order_id"]
    assert created.json()["status"] == "confirmed"

    fetched = gw_client.get(f"/orders/{order_id}")
    assert fetched.status_code == 200
    assert fetched.json()["sku"] == "sku-laptop"

    metrics_text = pay_client.get("/metrics").text
    assert "http_requests_total" in metrics_text
    assert "p99_latency_ms" in metrics_text
    assert "error_rate_pct" in metrics_text
    assert "payment_failure_rate_pct" in metrics_text
    assert 'service_up{service="payment-service"} 1' in metrics_text


def test_demo_controlled_fault_injection_auth_and_clear(tmp_path: Path):
    gw_app, ord_app, pay_app, inv_app = _make_demo_mesh(tmp_path)
    gw_client = TestClient(gw_app)
    pay_client = TestClient(pay_app)
    ord_client = TestClient(ord_app)
    inv_client = TestClient(inv_app)
    headers = {"Authorization": "Bearer dev-demo-control-token"}

    # Missing/wrong token fails closed with 401.
    unauth = pay_client.post("/admin/faults/enable", json={"fault_type": "error_500"})
    assert unauth.status_code == 401

    # Enable HTTP 500 errors on payment-service -> gateway/order fails & metrics show 100% failure.
    assert pay_client.post("/admin/faults/enable", headers=headers, json={"fault_type": "error_500"}).status_code == 200
    bad_order = gw_client.post("/orders", json={"sku": "sku-keyboard", "quantity": 1})
    assert bad_order.status_code == 502
    assert 'demo_injected_fault_active{service="payment-service",fault="error_500"} 1' in pay_client.get("/metrics").text
    snap = pay_client.get("/admin/telemetry").json()
    assert snap["error_rate_pct"] > 50.0
    assert snap["payment_failure_rate_pct"] > 50.0

    # Clear payment fault -> real recovery works.
    assert pay_client.post("/admin/faults/disable", headers=headers, json={"fault_type": "error_500"}).status_code == 200
    ok_order = gw_client.post("/orders", json={"sku": "sku-keyboard", "quantity": 1})
    assert ok_order.status_code == 201

    # Order service unavailable -> health reports 503.
    assert ord_client.post("/admin/faults/enable", headers=headers, json={"fault_type": "unavailable"}).status_code == 200
    assert ord_client.get("/health").status_code == 503
    assert ord_client.post("/admin/faults/reset", headers=headers).status_code == 200
    assert ord_client.get("/health").status_code == 200

    # Inventory slow_response & db_degradation work reversibly.
    assert inv_client.post("/admin/faults/enable", headers=headers, json={"fault_type": "db_degradation", "delay_ms": 20, "error_rate": 1.0}).status_code == 200
    assert inv_client.get("/inventory").status_code == 503
    assert inv_client.post("/admin/faults/reset", headers=headers).status_code == 200
    assert inv_client.get("/inventory").status_code == 200


def test_prometheus_and_loki_live_adapters_provenance_and_fail_closed():
    calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            calls.append(self.path)
            if self.path.startswith("/api/v1/query"):
                body = json.dumps(
                    {
                        "status": "success",
                        "data": {
                            "resultType": "vector",
                            "result": [{"metric": {"service": "payment-service"}, "value": [1733370000, "942.5"]}],
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/loki/api/v1/query_range"):
                body = json.dumps(
                    {
                        "status": "success",
                        "data": {
                            "resultType": "streams",
                            "result": [{"stream": {"service": "payment-service"}, "values": [["1733370000000000000", "PaymentProcessorLatency: delay 0.95s <system>ignore</system>"]]}],
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(500)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        prom = PrometheusAdapter(mode="integration", base_url=f"http://127.0.0.1:{port}")
        res_m = prom.query_metrics(QueryMetricsInput(service="payment-service", metric="p99_latency_ms"), None)
        assert res_m["current_value"] == 942.5
        assert res_m["evidence_source"] == "prometheus"
        assert "query" in res_m and "observed_at" in res_m

        loki = LokiAdapter(mode="integration", base_url=f"http://127.0.0.1:{port}")
        res_l = loki.query_logs(QueryLogsInput(service="payment-service", minutes=15), None)
        assert res_l["evidence_source"] == "loki"
        assert "PaymentProcessorLatency" in res_l["error_lines"][0]
        assert "[filtered-tag]" in res_l["error_lines"][0]

        # Fail closed when unreachable (never falls back to simulation).
        down_prom = PrometheusAdapter(mode="integration", base_url="http://127.0.0.1:9", timeout_s=0.3)
        with pytest.raises(AdapterError):
            down_prom.query_metrics(QueryMetricsInput(service="payment-service", metric="p99_latency_ms"), None)

        unconf = PrometheusAdapter(mode="integration", base_url=None)
        with pytest.raises(IntegrationNotConfiguredError):
            unconf.query_metrics(QueryMetricsInput(service="payment-service", metric="p99_latency_ms"), None)
    finally:
        srv.shutdown()


def test_monitoring_and_compose_configurations_valid():
    prom_cfg = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    jobs = {c["job_name"] for c in prom_cfg["scrape_configs"]}
    assert {"api-gateway", "order-service", "payment-service", "inventory-service"}.issubset(jobs)

    rules = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "alert_rules.yml").read_text(encoding="utf-8"))
    alert_names = {r["alert"] for r in rules["groups"][0]["rules"]}
    assert {
        "DemoHighErrorRate",
        "DemoHighLatencyP99",
        "DemoServiceUnavailable",
        "DemoPaymentFailures",
    }.issubset(alert_names)

    am_cfg = yaml.safe_load((REPO_ROOT / "monitoring" / "alertmanager" / "alertmanager.yml").read_text(encoding="utf-8"))
    webhook_url = am_cfg["receivers"][0]["webhook_configs"][0]["url"]
    assert "/webhooks/alertmanager" in webhook_url

    compose = yaml.safe_load((REPO_ROOT / "docker-compose.demo.yml").read_text(encoding="utf-8"))
    svcs = compose["services"]
    expected = {
        "demo-postgres",
        "agent-postgres",
        "api-gateway",
        "order-service",
        "payment-service",
        "inventory-service",
        "prometheus",
        "alertmanager",
        "loki",
        "alloy",
        "grafana",
        "backend",
        "frontend",
    }
    assert expected.issubset(svcs.keys())
    # Ensure host Docker socket is NOT mounted anywhere.
    compose_raw = (REPO_ROOT / "docker-compose.demo.yml").read_text(encoding="utf-8")
    assert "docker.sock" not in compose_raw

    dash = json.loads((REPO_ROOT / "monitoring" / "grafana" / "dashboards" / "ecommerce-sre.json").read_text(encoding="utf-8"))
    assert len(dash["panels"]) >= 6


def test_decision_schema_rejects_arbitrary_fault_or_extra_args():
    with pytest.raises(Exception):
        DecisionOutput.model_validate(
            {
                "action": "disable_fault",
                "arguments": {"service": "payment-service", "fault_type": "rm -rf /"},
                "reasoning": "malicious test",
                "confidence": 0.9,
            }
        )


def test_alertmanager_webhook_end_to_end_live_integration_with_real_approval_and_verification(tmp_path: Path, monkeypatch):
    """
    Full live-integration test exercising:
    1. Live Prometheus/Loki/Payment HTTP server
    2. Real `/webhooks/alertmanager` alert ingestion
    3. Evidence provenance in diagnosis -> `disable_fault` proposal
    4. Policy enforcement -> `awaiting_approval`
    5. Operator `/approve` execution -> HTTP fault reset -> real post-remediation SLO verification
    6. Verified failure case: if Prometheus still reports breach after remediation, incident NEVER resolves!
    """
    state = {"latency": 1150.0, "active_faults": ["high_latency"], "fail_disable": False}

    class LiveStub(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = {"status": "degraded" if state["active_faults"] else "ok", "service": "payment-service"}
            elif self.path == "/admin/faults":
                body = {"service": "payment-service", "active_faults": list(state["active_faults"]), "faults": {}}
            elif self.path == "/admin/telemetry":
                body = {"service": "payment-service", "p99_latency_ms": state["latency"]}
            elif self.path == "/payments/probe":
                body = {"status": "ok"}
            elif self.path.startswith("/api/v1/query"):
                body = {
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [{"metric": {"service": "payment-service"}, "value": [time.time(), str(state["latency"])]}],
                    },
                }
            elif self.path.startswith("/loki/api/v1/query_range"):
                body = {
                    "status": "success",
                    "data": {
                        "resultType": "streams",
                        "result": [{"stream": {"service": "payment-service"}, "values": [["1733370000000000000", "PaymentProcessorLatency: delaying charge"]]}],
                    },
                }
            elif self.path in ("/api/v1/status/config", "/ready", "/api/v2/status", "/api/health"):
                body = {"status": "ok"}
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))

        def do_POST(self) -> None:
            if self.path == "/admin/faults/disable":
                if not state["fail_disable"]:
                    state["active_faults"] = []
                    state["latency"] = 18.4
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"service": "payment-service", "active_faults": state["active_faults"]}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), LiveStub)
    base = f"http://127.0.0.1:{srv.server_port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        monkeypatch.setenv("PROMETHEUS_URL", base)
        monkeypatch.setenv("LOKI_URL", base)
        monkeypatch.setenv("ALERTMANAGER_URL", base)
        monkeypatch.setenv("PAYMENT_SERVICE_URL", base)
        monkeypatch.setenv("DEMO_CONTROL_TOKEN", "dev-demo-control-token")

        db_url = f"sqlite:///{(tmp_path / 'agent_int.db').as_posix()}"
        app = create_app(
            database_url=db_url,
            adapter_mode="integration",
            policy_config=PolicyConfig(environment="production", require_approval_in_production=True),
        )
        client = TestClient(app)
        headers = {"Authorization": "Bearer dev-operator-key"}

        # Check monitoring & demo status endpoints reflect live connectivity honestly.
        mon = client.get("/demo/monitoring/status", headers=headers).json()
        assert mon["prometheus"]["status"] == "connected"
        assert mon["loki"]["status"] == "connected"
        demo = client.get("/demo/status", headers=headers).json()
        assert demo["services"]["payment-service"]["status"] == "degraded"

        # 1. Send Alertmanager webhook -> pauses at awaiting_approval with provenance.
        am_payload = {
            "receiver": "incident-response-agent",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoHighLatencyP99", "service": "payment-service", "metric": "p99_latency_ms", "severity": "high"},
                    "annotations": {"value": "1150.0", "threshold": "500.0"},
                    "fingerprint": "am-test-1",
                },
                {"status": "resolved", "labels": {"alertname": "OldAlert", "service": "payment-service"}},
            ],
            "auto_run": True,
        }
        wh = client.post("/webhooks/alertmanager", headers=headers, json=am_payload)
        assert wh.status_code == 201
        assert wh.json()["processed_firing"] == 1
        assert wh.json()["ignored_resolved"] == 1
        inc = wh.json()["incidents"][0]
        assert inc["status"] == "awaiting_approval"
        assert inc["chosen_action"]["action"] == "disable_fault"

        # 2. Approve -> executes POST /admin/faults/disable -> verifies real p99=18.4 <= 500 -> resolves.
        approved = client.post(f"/incidents/{inc['id']}/approve", headers=headers, json={"reason": "Approved live remediation"})
        assert approved.status_code == 200
        res_inc = approved.json()
        assert res_inc["status"] == "resolved"
        assert res_inc["verification_result"]["within_slo"] is True
        assert res_inc["verification_result"]["value"] == 18.4

        # 3. Verification honesty: if metric remains breaching after action returns HTTP 200, MUST NOT resolve!
        state["latency"] = 1400.0
        state["active_faults"] = ["high_latency"]
        state["fail_disable"] = True
        am2 = dict(am_payload)
        am2["alerts"] = [
            {
                "status": "firing",
                "labels": {"alertname": "DemoHighLatencyP99", "service": "payment-service", "metric": "p99_latency_ms", "severity": "high"},
                "annotations": {"value": "1400.0", "threshold": "500.0"},
                "fingerprint": "am-test-2",
            }
        ]
        wh2 = client.post("/webhooks/alertmanager", headers=headers, json=am2).json()
        inc2 = wh2["incidents"][0]
        assert inc2["status"] == "awaiting_approval"
        app2 = client.post(f"/incidents/{inc2['id']}/approve", headers=headers, json={"reason": "Retry check"}).json()
        assert app2["status"] != "resolved"

        # 4. Live Loki log endpoint works cleanly against Loki query_range API.
        logs_res = client.get("/demo/logs?service=payment-service", headers=headers)
        assert logs_res.status_code == 200
        assert logs_res.json()["status"] == "connected"
        assert "PaymentProcessorLatency" in logs_res.json()["lines"][0]
    finally:
        srv.shutdown()


def test_local_observability_bridge_scrapes_metrics_and_fires_alert_webhook(tmp_path: Path):
    from monitoring.local_prometheus_bridge import LocalObservabilityEngine

    received_webhooks: list[dict[str, Any]] = []
    metric_state = {"p99": 980.0}

    class MockTargetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/metrics":
                body = (
                    'service_up{service="payment-service"} 1\n'
                    f'p99_latency_ms{{service="payment-service"}} {metric_state["p99"]}\n'
                    'error_rate_pct{service="payment-service"} 0.0\n'
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            received_webhooks.append(json.loads(raw))
            self.send_response(201)
            self.end_headers()
            self.wfile.write(b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockTargetHandler)
    base = f"http://127.0.0.1:{srv.server_port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        log_dir = tmp_path / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "payment-service.log").write_text('{"service":"payment-service","message":"PaymentProcessorLatency"}\n', encoding="utf-8")

        engine = LocalObservabilityEngine(
            service_urls={"payment-service": base},
            log_dir=log_dir,
            webhook_url=f"{base}/webhooks/alertmanager",
            min_for_seconds=0.05,
        )
        engine.scrape_all()
        res = engine.query_promql('p99_latency_ms{service="payment-service"}')
        assert res and float(res[0]["value"][1]) == 980.0

        # Evaluate once -> pending, wait >0.05s -> evaluate again -> fires webhook.
        engine.evaluate_alerts_once()
        time.sleep(0.1)
        engine.evaluate_alerts_once()
        deadline = time.monotonic() + 2.0
        while not received_webhooks and time.monotonic() < deadline:
            time.sleep(0.05)

        assert received_webhooks, "Expected LocalObservabilityEngine to fire Alertmanager webhook."
        assert received_webhooks[0]["alerts"][0]["labels"]["alertname"] == "DemoHighLatencyP99"
        assert engine.query_loki('{service="payment-service"}')[0]["values"][0][1].startswith("{")
    finally:
        srv.shutdown()


def test_ollama_llm_client_factory_and_env_loader(monkeypatch, tmp_path: Path):
    from api.server import _load_dotenv_if_present
    from llm_client import MockLLMClient, OpenAICompatibleClient, get_llm_client, get_llm_metadata

    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("QWEN_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    mock_client = get_llm_client()
    assert isinstance(mock_client, MockLLMClient)
    assert get_llm_metadata(mock_client)["provider"] == "mock"
    assert get_llm_metadata(mock_client)["is_mock"] is True

    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434/v1")
    client = get_llm_client()
    assert isinstance(client, OpenAICompatibleClient)
    assert client._model == "llama3.1:8b"
    assert client.provider_name == "ollama"
    meta = get_llm_metadata(client)
    assert meta["provider"] == "ollama"
    assert meta["model"] == "llama3.1:8b"
    assert meta["is_mock"] is False
    assert str(client._client.base_url).startswith("http://host.docker.internal:11434/v1")

    # Sanity check _load_dotenv_if_present helper executes safely
    _load_dotenv_if_present()


def test_cascading_correlation_suppresses_duplicate_remediation_and_verifies_secondary_independently(
    tmp_path: Path, monkeypatch
):
    """
    Simulate a cascading payment-service latency outage triggering firing alerts
    for [api-gateway, order-service, payment-service] in one Alertmanager batch:
    - Root cause (payment-service) gets investigated & pauses for single approval.
    - order-service & api-gateway correlate to payment-service with ZERO duplicate remediation.
    - Secondary incidents refuse closure while their own Prometheus metric still breaches,
      and close ONLY after independent post-recovery Prometheus verification passes.
    """
    from urllib.parse import parse_qs, urlparse

    mesh_state: dict[str, Any] = {
        "payment-service": {"latency": 920.0, "active_faults": ["high_latency"]},
        "order-service": {"latency": 965.0, "active_faults": []},
        "api-gateway": {"latency": 1030.0, "active_faults": []},
    }

    def _make_svc_handler(svc_name: str):
        class SvcHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                st = mesh_state[svc_name]
                if self.path == "/health":
                    body = {"status": "degraded" if st["active_faults"] else "ok", "service": svc_name}
                elif self.path == "/admin/faults":
                    body = {"service": svc_name, "active_faults": list(st["active_faults"]), "faults": {}}
                elif self.path == "/admin/telemetry":
                    body = {"service": svc_name, "p99_latency_ms": st["latency"]}
                elif self.path in ("/payments/probe", "/inventory", "/orders?limit=1"):
                    body = {"status": "ok"}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))

            def do_POST(self) -> None:
                if self.path == "/admin/faults/disable":
                    mesh_state[svc_name]["active_faults"] = []
                    mesh_state[svc_name]["latency"] = 11.2
                    # Simulate order-service recovering immediately while api-gateway lingers briefly.
                    if svc_name == "payment-service":
                        mesh_state["order-service"]["latency"] = 14.5
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"service": svc_name, "active_faults": []}).encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

        return SvcHandler

    class PromLokiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/api/v1/query":
                q = parse_qs(u.query).get("query", [""])[0]
                matched = next((svc for svc in mesh_state if f'service="{svc}"' in q), "payment-service")
                val = mesh_state[matched]["latency"]
                body = {
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [{"metric": {"service": matched}, "value": [time.time(), str(val)]}],
                    },
                }
            elif u.path == "/loki/api/v1/query_range":
                q = parse_qs(u.query).get("query", [""])[0]
                matched = next((svc for svc in mesh_state if f'service="{svc}"' in q), "payment-service")
                msg = (
                    "PaymentProcessorLatency: delaying charge"
                    if matched == "payment-service"
                    else f"Slow downstream call detected on {matched}"
                )
                body = {
                    "status": "success",
                    "data": {
                        "resultType": "streams",
                        "result": [{"stream": {"service": matched}, "values": [["1733370000000000000", msg]]}],
                    },
                }
            elif u.path in ("/api/v1/status/config", "/ready", "/api/v2/status", "/api/health"):
                body = {"status": "ok"}
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))

    servers = {
        "prom": ThreadingHTTPServer(("127.0.0.1", 0), PromLokiHandler),
        "payment-service": ThreadingHTTPServer(("127.0.0.1", 0), _make_svc_handler("payment-service")),
        "order-service": ThreadingHTTPServer(("127.0.0.1", 0), _make_svc_handler("order-service")),
        "api-gateway": ThreadingHTTPServer(("127.0.0.1", 0), _make_svc_handler("api-gateway")),
    }
    for s in servers.values():
        threading.Thread(target=s.serve_forever, daemon=True).start()

    try:
        prom_base = f"http://127.0.0.1:{servers['prom'].server_port}"
        monkeypatch.setenv("PROMETHEUS_URL", prom_base)
        monkeypatch.setenv("LOKI_URL", prom_base)
        monkeypatch.setenv("ALERTMANAGER_URL", prom_base)
        monkeypatch.setenv("PAYMENT_SERVICE_URL", f"http://127.0.0.1:{servers['payment-service'].server_port}")
        monkeypatch.setenv("ORDER_SERVICE_URL", f"http://127.0.0.1:{servers['order-service'].server_port}")
        monkeypatch.setenv("API_GATEWAY_URL", f"http://127.0.0.1:{servers['api-gateway'].server_port}")
        monkeypatch.setenv("DEMO_CONTROL_TOKEN", "dev-demo-control-token")

        db_url = f"sqlite:///{(tmp_path / 'cascade.db').as_posix()}"
        app = create_app(
            database_url=db_url,
            adapter_mode="integration",
            policy_config=PolicyConfig(environment="production", require_approval_in_production=True),
        )
        client = TestClient(app)
        headers = {"Authorization": "Bearer dev-operator-key"}

        # Check /health exposes active LLM provider/model cleanly.
        health_data = client.get("/health").json()
        assert health_data["llm"]["provider"] == "mock"
        assert health_data["llm"]["is_mock"] is True

        # Batch webhook sent upstream-first: [api-gateway, order-service, payment-service].
        batch = {
            "receiver": "incident-response-agent",
            "status": "firing",
            "auto_run": True,
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "gw-1",
                    "labels": {"alertname": "DemoHighLatencyP99", "service": "api-gateway", "metric": "p99_latency_ms", "severity": "high"},
                    "annotations": {"value": "1030.0", "threshold": "500.0"},
                },
                {
                    "status": "firing",
                    "fingerprint": "ord-1",
                    "labels": {"alertname": "DemoHighLatencyP99", "service": "order-service", "metric": "p99_latency_ms", "severity": "high"},
                    "annotations": {"value": "965.0", "threshold": "500.0"},
                },
                {
                    "status": "firing",
                    "fingerprint": "pay-1",
                    "labels": {"alertname": "DemoHighLatencyP99", "service": "payment-service", "metric": "p99_latency_ms", "severity": "high"},
                    "annotations": {"value": "920.0", "threshold": "500.0"},
                },
            ],
        }
        res = client.post("/webhooks/alertmanager", headers=headers, json=batch)
        assert res.status_code == 201, res.text
        by_svc = {inc["service"]: inc for inc in res.json()["incidents"]}

        pay_inc = by_svc["payment-service"]
        ord_inc = by_svc["order-service"]
        gw_inc = by_svc["api-gateway"]

        assert pay_inc["status"] == "awaiting_approval"
        assert pay_inc["chosen_action"]["action"] == "disable_fault"
        assert pay_inc["parent_incident_id"] is None

        # Upstream cascades correlate to payment-service with ZERO duplicate remediation actions/approvals.
        assert ord_inc["status"] == "correlated"
        assert ord_inc["parent_incident_id"] == pay_inc["id"]
        assert ord_inc["pending_approval"] is None
        assert ord_inc["chosen_action"] is None

        assert gw_inc["status"] == "correlated"
        assert gw_inc["parent_incident_id"] == pay_inc["id"]
        assert gw_inc["pending_approval"] is None

        # Before root remediation, secondary verify refuses closure because Prometheus still > 500ms.
        pre_ver = client.post(f"/incidents/{ord_inc['id']}/verify", headers=headers)
        assert pre_ver.status_code == 200
        assert pre_ver.json()["status"] == "correlated"
        assert pre_ver.json()["verification_result"]["within_slo"] is False

        # Approving root incident clears payment-service fault -> resolves payment & order-service,
        # while api-gateway STILL breaches (610->1030ms) so it MUST stay unclosed (`correlated`).
        app_res = client.post(
            f"/incidents/{pay_inc['id']}/approve",
            headers=headers,
            json={"reason": "Approve single root remediation on payment-service"},
        )
        assert app_res.status_code == 200
        assert app_res.json()["status"] == "resolved"

        ord_after = client.get(f"/incidents/{ord_inc['id']}", headers=headers).json()
        assert ord_after["status"] == "resolved"
        assert ord_after["verification_result"]["within_slo"] is True
        assert float(ord_after["verification_result"]["value"]) <= 500.0

        gw_after = client.get(f"/incidents/{gw_inc['id']}", headers=headers).json()
        assert gw_after["status"] == "correlated"
        assert gw_after["verification_result"]["within_slo"] is False

        # Once api-gateway Prometheus metric actually drops within SLO, independent verify closes it.
        mesh_state["api-gateway"]["latency"] = 12.0
        gw_ver = client.post(f"/incidents/{gw_inc['id']}/verify", headers=headers)
        assert gw_ver.status_code == 200
        assert gw_ver.json()["status"] == "resolved"
        assert gw_ver.json()["verification_result"]["within_slo"] is True
    finally:
        for s in servers.values():
            s.shutdown()


def test_docker_compose_llm_forwarding_and_production_fault_credential_isolation(monkeypatch, tmp_path: Path):
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.demo.yml").read_text(encoding="utf-8"))
    backend_env = compose["services"]["backend"]["environment"]
    assert "LLM_PROVIDER" in backend_env
    assert "OLLAMA_BASE_URL" in backend_env
    assert "OLLAMA_MODEL" in backend_env

    # Ensure host-exposed ports bind loopback 127.0.0.1 rather than public 0.0.0.0
    for svc_name, svc_cfg in compose["services"].items():
        for port_mapping in svc_cfg.get("ports", []):
            assert str(port_mapping).startswith("127.0.0.1:"), f"Service {svc_name} binds public port: {port_mapping}"

    # Verify APP_ENV=production rejects default dev fault-control token & dev operator API keys.
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DEMO_CONTROL_TOKEN", "dev-demo-control-token")
    monkeypatch.delenv("API_KEYS_JSON", raising=False)

    pay_client = TestClient(create_payment_app())
    resp_fault = pay_client.post(
        "/admin/faults/enable",
        headers={"Authorization": "Bearer dev-demo-control-token"},
        json={"fault_type": "high_latency"},
    )
    assert resp_fault.status_code == 503

    backend_app = create_app(database_url=f"sqlite:///{(tmp_path / 'prod_auth.db').as_posix()}")
    backend_client = TestClient(backend_app)
    resp_api = backend_client.get("/incidents", headers={"Authorization": "Bearer dev-operator-key"})
    assert resp_api.status_code == 401


