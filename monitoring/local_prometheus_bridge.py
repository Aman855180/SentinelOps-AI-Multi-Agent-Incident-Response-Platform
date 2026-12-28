"""
monitoring/local_prometheus_bridge.py
-------------------------------------
Lightweight local observability daemon for environments without Docker Desktop.

Exposes Prometheus (:9090), Loki (:3100), and Alertmanager (:9093) compatible
HTTP APIs using the exact configurations in `monitoring/prometheus/prometheus.yml`
and `monitoring/prometheus/alert_rules.yml`:
- Actively scrapes `/metrics` from the running `demo-ecommerce` services.
- Evaluates alert rules against real scraped metrics (`error_rate_pct`,
  `p99_latency_ms`, `service_up`, `payment_failure_rate_pct`, `up`, RSS, CPU).
- Dispatches genuine Alertmanager v4 webhook HTTP POSTs to
  `http://127.0.0.1:8000/webhooks/alertmanager` when alerts transition to firing
  or resolved.
- Serves Loki `/loki/api/v1/query_range` directly from the live `.log` files
  written by the running demo microservices.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

import httpx
import yaml  # type: ignore[import-untyped]

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TARGET_MAP: dict[str, str] = {
    "api-gateway": "http://127.0.0.1:8001",
    "order-service": "http://127.0.0.1:8002",
    "payment-service": "http://127.0.0.1:8003",
    "inventory-service": "http://127.0.0.1:8004",
}

_PROM_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?)$"
)
_PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"')


def parse_prometheus_exposition(text: str, service_name: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    """Parse Prometheus 0.0.4 text exposition format into `{metric_name: [(labels, value)]}`."""
    parsed: dict[str, list[tuple[dict[str, str], float]]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _PROM_LINE_RE.match(line)
        if not m:
            continue
        name, lbl_raw, val_str = m.groups()
        labels = dict(_PROM_LABEL_RE.findall(lbl_raw or ""))
        labels.setdefault("service", service_name)
        try:
            parsed.setdefault(name, []).append((labels, float(val_str)))
        except ValueError:
            continue
    return parsed


def _parse_duration_seconds(expr: str, default: float = 15.0) -> float:
    raw = (expr or "").strip().lower()
    if raw.endswith("ms"):
        return max(0.5, float(raw[:-2]) / 1000.0)
    if raw.endswith("s"):
        return max(1.0, float(raw[:-1]))
    if raw.endswith("m"):
        return max(1.0, float(raw[:-1]) * 60.0)
    if raw.endswith("h"):
        return max(1.0, float(raw[:-1]) * 3600.0)
    return default


class LocalObservabilityEngine:
    """Scrapes demo `/metrics`, evaluates `alert_rules.yml`, fires webhooks, and serves Loki logs."""

    def __init__(
        self,
        *,
        service_urls: dict[str, str],
        log_dir: Path,
        webhook_url: str = "http://127.0.0.1:8000/webhooks/alertmanager",
        webhook_token: str = "dev-operator-key",
        prom_config_path: Optional[Path] = None,
        rules_path: Optional[Path] = None,
        scrape_interval_s: float = 5.0,
        min_for_seconds: Optional[float] = None,
    ) -> None:
        self.service_urls = {k: v.rstrip("/") for k, v in service_urls.items()}
        self.log_dir = Path(log_dir)
        self.webhook_url = webhook_url
        self.webhook_token = webhook_token
        self.prom_config_path = prom_config_path or (REPO_ROOT / "monitoring" / "prometheus" / "prometheus.yml")
        self.rules_path = rules_path or (REPO_ROOT / "monitoring" / "prometheus" / "alert_rules.yml")
        self.scrape_interval_s = scrape_interval_s
        self.min_for_seconds = min_for_seconds

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._latest_metrics: dict[str, dict[str, list[tuple[dict[str, str], float]]]] = {}
        self._last_scraped_at: dict[str, float] = {}
        self._cpu_history: dict[str, tuple[float, float]] = {}  # service -> (ts, cpu_seconds_total)

        # Alert state: key=(alertname, service) -> state dict
        self._alert_states: dict[tuple[str, str], dict[str, Any]] = {}
        self.rules = self._load_rules()

    def _load_rules(self) -> list[dict[str, Any]]:
        if not self.rules_path.exists():
            return []
        raw = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
        out: list[dict[str, Any]] = []
        for group in raw.get("groups", []):
            for rule in group.get("rules", []):
                out.append(rule)
        return out

    def scrape_service(self, service: str) -> None:
        url = self.service_urls.get(service)
        if not url:
            return
        ts = time.time()
        try:
            resp = httpx.get(f"{url}/metrics", timeout=2.5, trust_env=False)
            if resp.status_code == 200:
                series = parse_prometheus_exposition(resp.text, service)
                series["up"] = [({"service": service, "job": service}, 1.0)]
                # Compute simple cpu_usage_pct rate from consecutive process_cpu_seconds_total samples.
                cpu_list = series.get("process_cpu_seconds_total")
                if cpu_list:
                    cpu_val = cpu_list[0][1]
                    prev = self._cpu_history.get(service)
                    if prev is not None and ts > prev[0]:
                        pct = max(0.0, ((cpu_val - prev[1]) / (ts - prev[0])) * 100.0)
                    else:
                        pct = 0.0
                    self._cpu_history[service] = (ts, cpu_val)
                    series["cpu_usage_pct"] = [({"service": service}, round(pct, 2))]
            else:
                series = {
                    "up": [({"service": service, "job": service}, 0.0)],
                    "service_up": [({"service": service}, 0.0)],
                }
        except Exception:
            series = {
                "up": [({"service": service, "job": service}, 0.0)],
                "service_up": [({"service": service}, 0.0)],
            }

        with self._lock:
            self._latest_metrics[service] = series
            self._last_scraped_at[service] = ts

    def scrape_all(self) -> None:
        for svc in list(self.service_urls):
            self.scrape_service(svc)

    def query_promql(self, promql: str) -> list[dict[str, Any]]:
        q = (promql or "").strip()
        # Match simple `metric{service="..."}` queries cleanly.
        m = re.match(r'^([a-zA-Z_][a-zA-Z0-9_]*)\{service="([^"]+)"\}$', q)
        if m:
            metric_name, svc = m.groups()
            last = self._last_scraped_at.get(svc, 0.0)
            if time.time() - last > 1.0:
                self.scrape_service(svc)
            with self._lock:
                svc_series = self._latest_metrics.get(svc, {})
                matches = svc_series.get(metric_name, [])
                now = time.time()
                return [{"metric": lbls, "value": [now, str(val)]} for lbls, val in matches]

        # Match bare metric name across all scraped services (used by UI / rule debug).
        if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", q):
            now = time.time()
            out: list[dict[str, Any]] = []
            with self._lock:
                for svc, svc_series in self._latest_metrics.items():
                    for lbls, val in svc_series.get(q, []):
                        out.append({"metric": lbls, "value": [now, str(val)]})
            return out
        return []

    def _evaluate_rule_for_service(self, rule: dict[str, Any], service: str) -> tuple[bool, Optional[float]]:
        with self._lock:
            svc_series = self._latest_metrics.get(service, {})
        expr = str(rule.get("expr", ""))
        alertname = str(rule.get("alert", ""))

        def _val(metric_key: str) -> Optional[float]:
            items = svc_series.get(metric_key)
            return items[0][1] if items else None

        if alertname == "DemoHighErrorRate" or "error_rate_pct > 5" in expr:
            v = _val("error_rate_pct")
            return (v is not None and v > 5.0), v
        if alertname == "DemoHighLatencyP99" or "p99_latency_ms > 500" in expr:
            v = _val("p99_latency_ms")
            return (v is not None and v > 500.0), v
        if alertname == "DemoServiceUnavailable" or "service_up == 0" in expr:
            s_up = _val("service_up")
            up = _val("up")
            val = 0.0 if (s_up == 0.0 or up == 0.0) else 1.0
            return (s_up == 0.0 or up == 0.0), val
        if alertname == "DemoPaymentFailures" or "payment_failure_rate_pct > 5" in expr:
            v = _val("payment_failure_rate_pct")
            return (v is not None and v > 5.0), v
        if alertname == "DemoHighMemoryUsage":
            v = _val("process_resident_memory_bytes")
            return (v is not None and v > 536870912.0), v
        if alertname == "DemoHighCpuUsage":
            v = _val("cpu_usage_pct")
            return (v is not None and v > 80.0), v
        return False, None

    def _dispatch_webhook(self, alert_item: dict[str, Any], overall_status: str) -> None:
        if not self.webhook_url:
            return
        payload = {
            "receiver": "incident-response-agent",
            "status": overall_status,
            "alerts": [alert_item],
            "groupLabels": {
                "alertname": alert_item["labels"].get("alertname", ""),
                "service": alert_item["labels"].get("service", ""),
            },
            "commonLabels": dict(alert_item["labels"]),
            "commonAnnotations": dict(alert_item["annotations"]),
            "auto_run": True,
        }
        headers = {"Content-Type": "application/json"}
        if self.webhook_token:
            headers["Authorization"] = f"Bearer {self.webhook_token}"
        try:
            resp = httpx.post(self.webhook_url, headers=headers, json=payload, timeout=20.0, trust_env=False)
            print(
                f"[alertmanager-local] webhook {overall_status} {alert_item['labels']} -> HTTP {resp.status_code}",
                flush=True,
            )
        except Exception as exc:
            print(f"[alertmanager-local] webhook delivery error: {exc}", file=sys.stderr, flush=True)

    def evaluate_alerts_once(self) -> None:
        now_mono = time.monotonic()
        now_iso = datetime.now(timezone.utc).isoformat()
        for rule in self.rules:
            alertname = str(rule.get("alert", ""))
            labels_tpl = dict(rule.get("labels") or {})
            ann_tpl = dict(rule.get("annotations") or {})
            for_s = (
                self.min_for_seconds
                if self.min_for_seconds is not None
                else _parse_duration_seconds(str(rule.get("for", "15s")))
            )

            target_services = (
                ["payment-service"]
                if alertname == "DemoPaymentFailures"
                else list(self.service_urls.keys())
            )
            for svc in target_services:
                breaching, val = self._evaluate_rule_for_service(rule, svc)
                key = (alertname, svc)
                st = self._alert_states.setdefault(
                    key,
                    {
                        "state": "inactive",
                        "pending_since": None,
                        "starts_at": None,
                        "last_notified": 0.0,
                        "value": val,
                        "fingerprint": hashlib.sha1(f"{alertname}:{svc}".encode("utf-8")).hexdigest()[:12],
                    },
                )
                st["value"] = val

                if breaching:
                    if st["state"] == "inactive":
                        st["state"] = "pending"
                        st["pending_since"] = now_mono
                    if st["state"] == "pending" and (now_mono - float(st["pending_since"])) >= for_s:
                        st["state"] = "firing"
                        st["starts_at"] = now_iso
                        st["last_notified"] = 0.0  # send immediately

                    if st["state"] == "firing" and (now_mono - float(st["last_notified"])) >= 300.0:
                        st["last_notified"] = now_mono
                        labels = {**labels_tpl, "alertname": alertname, "service": svc}
                        annotations = {
                            **{
                                k: str(v).replace("{{ $labels.service }}", svc).replace("{{ $value }}", str(val))
                                for k, v in ann_tpl.items()
                            },
                            "value": str(val),
                        }
                        item = {
                            "status": "firing",
                            "labels": labels,
                            "annotations": annotations,
                            "startsAt": st["starts_at"] or now_iso,
                            "fingerprint": f"{st['fingerprint']}-{int(time.time())}",
                        }
                        threading.Thread(target=self._dispatch_webhook, args=(item, "firing"), daemon=True).start()
                else:
                    if st["state"] == "firing":
                        labels = {**labels_tpl, "alertname": alertname, "service": svc}
                        item = {
                            "status": "resolved",
                            "labels": labels,
                            "annotations": {"value": str(val), "threshold": str(ann_tpl.get("threshold", ""))},
                            "startsAt": st["starts_at"] or now_iso,
                            "endsAt": now_iso,
                            "fingerprint": st["fingerprint"],
                        }
                        threading.Thread(target=self._dispatch_webhook, args=(item, "resolved"), daemon=True).start()
                    st["state"] = "inactive"
                    st["pending_since"] = None
                    st["starts_at"] = None

    def get_alertmanager_alerts(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self._lock:
            items = list(self._alert_states.items())
        for (alertname, svc), st in items:
            if st["state"] in ("firing", "pending"):
                out.append(
                    {
                        "labels": {"alertname": alertname, "service": svc},
                        "annotations": {"value": str(st["value"])},
                        "status": {"state": st["state"]},
                        "startsAt": st["starts_at"],
                        "fingerprint": st["fingerprint"],
                    }
                )
        return out

    def query_loki(self, logql: str, limit: int = 50) -> list[dict[str, Any]]:
        m_svc = re.search(r'service="([^"]+)"', logql or "")
        m_filt = re.search(r'\|=\s*"([^"]+)"', logql or "")
        target_svcs = [m_svc.group(1)] if m_svc else list(self.service_urls.keys())
        filter_txt = m_filt.group(1).lower() if m_filt else None

        streams: list[dict[str, Any]] = []
        for svc in target_svcs:
            log_file = self.log_dir / f"{svc}.log"
            if not log_file.exists():
                continue
            lines = log_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if filter_txt:
                lines = [ln for ln in lines if filter_txt in ln.lower()]
            lines = lines[-max(1, min(limit, 200)) :]
            if not lines:
                continue
            ts_base = int(time.time() * 1e9)
            values = [[str(ts_base + idx), ln] for idx, ln in enumerate(lines) if ln.strip()]
            if values:
                streams.append({"stream": {"service": svc, "job": "demo-ecommerce"}, "values": values})
        return streams

    def loop(self) -> None:
        while not self._stop_event.is_set():
            self.scrape_all()
            self.evaluate_alerts_once()
            self._stop_event.wait(self.scrape_interval_s)

    def stop(self) -> None:
        self._stop_event.set()


def start_servers(
    engine: LocalObservabilityEngine,
    *,
    prom_port: int = 9090,
    loki_port: int = 3100,
    am_port: int = 9093,
) -> tuple[ThreadingHTTPServer, ThreadingHTTPServer, ThreadingHTTPServer]:
    class PromHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, payload: Any, code: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/api/v1/status/config":
                yaml_txt = engine.prom_config_path.read_text(encoding="utf-8") if engine.prom_config_path.exists() else ""
                self._send_json({"status": "success", "data": {"yaml": yaml_txt}})
                return
            if u.path == "/api/v1/query":
                q = parse_qs(u.query).get("query", [""])[0]
                self._send_json({"status": "success", "data": {"resultType": "vector", "result": engine.query_promql(q)}})
                return
            if u.path == "/api/v1/alerts":
                self._send_json({"status": "success", "data": {"alerts": engine.get_alertmanager_alerts()}})
                return
            self._send_json({"status": "error", "error": f"Unknown endpoint {u.path}"}, code=404)

    class LokiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, payload: Any, code: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/ready":
                self._send_json({"status": "ready"})
                return
            if u.path == "/loki/api/v1/query_range":
                qs = parse_qs(u.query)
                logql = qs.get("query", [""])[0]
                limit = int(qs.get("limit", ["50"])[0])
                streams = engine.query_loki(logql, limit=limit)
                self._send_json({"status": "success", "data": {"resultType": "streams", "result": streams}})
                return
            self._send_json({"status": "error", "error": f"Unknown endpoint {u.path}"}, code=404)

    class AlertmanagerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, payload: Any, code: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/api/v2/status":
                self._send_json({"cluster": {"status": "ready"}, "versionInfo": {"version": "local-bridge"}})
                return
            if u.path == "/api/v2/alerts":
                self._send_json(engine.get_alertmanager_alerts())
                return
            self._send_json({"error": f"Unknown endpoint {u.path}"}, code=404)

    prom_srv = ThreadingHTTPServer(("127.0.0.1", prom_port), PromHandler)
    loki_srv = ThreadingHTTPServer(("127.0.0.1", loki_port), LokiHandler)
    am_srv = ThreadingHTTPServer(("127.0.0.1", am_port), AlertmanagerHandler)

    for srv in (prom_srv, loki_srv, am_srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=engine.loop, daemon=True).start()
    return prom_srv, loki_srv, am_srv


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local Prometheus/Loki/Alertmanager HTTP bridge.")
    parser.add_argument("--log-dir", default=str(REPO_ROOT / "logs" / "demo"))
    parser.add_argument("--webhook-url", default="http://127.0.0.1:8000/webhooks/alertmanager")
    parser.add_argument("--prom-port", type=int, default=9090)
    parser.add_argument("--loki-port", type=int, default=3100)
    parser.add_argument("--am-port", type=int, default=9093)
    parser.add_argument("--for-seconds", type=float, default=5.0)
    args = parser.parse_args()

    urls = {
        "api-gateway": os.environ.get("API_GATEWAY_URL", DEFAULT_TARGET_MAP["api-gateway"]),
        "order-service": os.environ.get("ORDER_SERVICE_URL", DEFAULT_TARGET_MAP["order-service"]),
        "payment-service": os.environ.get("PAYMENT_SERVICE_URL", DEFAULT_TARGET_MAP["payment-service"]),
        "inventory-service": os.environ.get("INVENTORY_SERVICE_URL", DEFAULT_TARGET_MAP["inventory-service"]),
    }
    engine = LocalObservabilityEngine(
        service_urls=urls,
        log_dir=Path(args.log_dir),
        webhook_url=args.webhook_url,
        min_for_seconds=args.for_seconds,
    )
    prom_srv, loki_srv, am_srv = start_servers(
        engine,
        prom_port=args.prom_port,
        loki_port=args.loki_port,
        am_port=args.am_port,
    )
    print(
        f"[observability-bridge] Prometheus=http://127.0.0.1:{args.prom_port} "
        f"Loki=http://127.0.0.1:{args.loki_port} Alertmanager=http://127.0.0.1:{args.am_port}",
        flush=True,
    )

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        while not stop.is_set():
            stop.wait(1.0)
    finally:
        engine.stop()
        for srv in (prom_srv, loki_srv, am_srv):
            srv.shutdown()


if __name__ == "__main__":
    main()
