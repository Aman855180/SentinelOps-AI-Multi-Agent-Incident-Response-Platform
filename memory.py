"""
memory.py
---------
Working & Long-Term Episodic Incident Memory + Runbook Store.

Design notes:
- Provides a clean `IncidentMemoryStore` interface (in-memory in P2; will be
  backed by PostgreSQL + pgvector in P3) with:
  1. Alert deduplication within a configurable time window.
  2. Episodic retrieval of past incidents (keyed by service, metric, keywords).
  3. Staleness filtering (`max_age_days`) so outdated incidents do not mislead
     current root-cause analysis.
  4. Runbook retrieval with untrusted-text sanitization to prevent indirect
     prompt injection.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading
from typing import Any, Optional

from pydantic import BaseModel, Field

from adapters.base import sanitize_untrusted_text


class HistoricalIncidentRecord(BaseModel):
    incident_id: str
    service: str
    metric: str
    root_cause: str
    category: str = "unknown"
    actions_taken: list[str] = Field(default_factory=list)
    outcome: str  # "resolved" | "escalated" | "failed"
    lessons_learned: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RunbookEntry(BaseModel):
    runbook_id: str
    service: str
    title: str
    symptoms: list[str] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    contraindications: list[str] = Field(default_factory=list)
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


DEFAULT_RUNBOOKS: list[RunbookEntry] = [
    RunbookEntry(
        runbook_id="RB-OOM-01",
        service="payments-worker",
        title="Payments Worker Memory Exhaustion (OOMKilled)",
        symptoms=["OOMKilled", "memory_usage_pct", "CrashLoopBackOff"],
        recommended_steps=["Verify pod restart/OOM events", "Scale service replicas horizontally"],
        contraindications=["Do not bare-restart without scaling if traffic/memory remains elevated"],
    ),
    RunbookEntry(
        runbook_id="RB-DB-02",
        service="checkout-api",
        title="Checkout API Upstream Database Pool Saturation",
        symptoms=["ConnectionPoolTimeoutError", "too many connections", "p99_latency_ms"],
        recommended_steps=["Check database dependency health", "Escalate to DBA/on-call if database degraded"],
        contraindications=["Do not restart or rollback checkout-api when upstream database is degraded"],
    ),
    RunbookEntry(
        runbook_id="RB-DEPLOY-03",
        service="notification-service",
        title="Notification Service Regression / Unhandled Exception",
        symptoms=["NullPointerException", "error_rate_pct", "recent deploy"],
        recommended_steps=["Check recent deployments", "Restart service for transient fault or rollback with deploy evidence"],
        contraindications=["Never rollback without confirmed recent deployment regression"],
    ),
    RunbookEntry(
        runbook_id="RB-DEMO-PAY-04",
        service="payment-service",
        title="Payment Service Latency / HTTP 500 Fault Recovery",
        symptoms=["PaymentProcessorLatency", "PaymentGateway500Error", "p99_latency_ms", "error_rate_pct", "payment_failure_rate_pct"],
        recommended_steps=["Inspect payment-service active faults and Loki error logs", "Disable confirmed injected fault safely and verify p99 latency / error rate"],
        contraindications=["Never run arbitrary shell commands; require human approval in production policy"],
    ),
    RunbookEntry(
        runbook_id="RB-DEMO-ORD-05",
        service="order-service",
        title="Order Service Availability & Downstream Payment/Inventory Degraded Recovery",
        symptoms=["ServiceUnavailableError", "UpstreamPaymentFailure", "UpstreamInventoryFailure", "DatabaseConnectionError"],
        recommended_steps=["Inspect order-service and downstream inventory/payment health", "Disable confirmed fault or escalate if critical availability loss"],
        contraindications=["Do not restart downstream dependency blindly without inspecting active faults"],
    ),
    RunbookEntry(
        runbook_id="RB-DEMO-INV-06",
        service="inventory-service",
        title="Inventory Service Database Degradation & Slow Response",
        symptoms=["DatabaseConnectionTimeout", "SlowResponse", "p99_latency_ms", "db_connection_errors_total"],
        recommended_steps=["Check active faults on inventory-service", "Disable db_degradation or slow_response fault safely via control plane"],
        contraindications=["Verify database query recovery via Prometheus metrics before resolving"],
    ),
    RunbookEntry(
        runbook_id="RB-DEMO-GW-07",
        service="api-gateway",
        title="API Gateway Edge Routing & Downstream Error Propagation",
        symptoms=["GatewayOrderFailed", "GatewayInternalError", "DownstreamTransportError"],
        recommended_steps=["Inspect downstream order/payment/inventory service health", "Clear edge faults or correlate upstream error sources"],
        contraindications=["Check downstream services before mutating api-gateway state"],
    ),
]


class IncidentMemoryStore:
    """Thread-safe episodic incident memory, deduplication index, and runbook store."""

    def __init__(self, seed_runbooks: bool = True) -> None:
        self._lock = threading.Lock()
        self._incidents: list[HistoricalIncidentRecord] = []
        self._active_alerts: dict[tuple[str, str], tuple[str, datetime]] = {}
        self._runbooks: list[RunbookEntry] = list(DEFAULT_RUNBOOKS) if seed_runbooks else []

    def register_alert_or_detect_duplicate(
        self,
        *,
        incident_id: str,
        service: str,
        metric: str,
        window_minutes: int = 15,
        now: Optional[datetime] = None,
    ) -> tuple[bool, Optional[str]]:
        """
        Check if an active alert for `(service, metric)` was already ingested
        within `window_minutes`. Returns `(is_duplicate, original_incident_id)`.
        """
        current = now or datetime.now(timezone.utc)
        key = (service, metric)
        with self._lock:
            existing = self._active_alerts.get(key)
            if existing is not None:
                orig_id, seen_at = existing
                if orig_id != incident_id and (current - seen_at) <= timedelta(minutes=window_minutes):
                    return True, orig_id
            self._active_alerts[key] = (incident_id, current)
            return False, None

    def record_incident(self, record: HistoricalIncidentRecord) -> None:
        with self._lock:
            self._incidents.append(record)

    def add_runbook(self, entry: RunbookEntry) -> None:
        with self._lock:
            self._runbooks.append(entry)

    def search_similar_incidents(
        self,
        *,
        service: str,
        metric: Optional[str] = None,
        max_age_days: int = 90,
        limit: int = 5,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """
        Retrieve relevant past incidents for `service`, filtering out stale
        records older than `max_age_days` so outdated context cannot mislead RCA.
        """
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(days=max_age_days)
        matches: list[dict[str, Any]] = []
        stale_filtered = 0

        with self._lock:
            snapshot = list(self._incidents)

        for rec in reversed(snapshot):
            if rec.service != service:
                continue
            try:
                created = datetime.fromisoformat(rec.created_at)
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
            except Exception:
                created = current
            if created < cutoff:
                stale_filtered += 1
                continue
            score = 2 if (metric and rec.metric == metric) else 1
            matches.append(
                {
                    "incident_id": rec.incident_id,
                    "service": sanitize_untrusted_text(rec.service, 120),
                    "metric": sanitize_untrusted_text(rec.metric, 120),
                    "root_cause": sanitize_untrusted_text(rec.root_cause, 400),
                    "category": rec.category,
                    "actions_taken": [sanitize_untrusted_text(a, 160) for a in rec.actions_taken[:5]],
                    "outcome": rec.outcome,
                    "lessons_learned": sanitize_untrusted_text(rec.lessons_learned, 300),
                    "created_at": rec.created_at,
                    "_score": score,
                }
            )

        matches.sort(key=lambda m: m["_score"], reverse=True)
        for m in matches:
            m.pop("_score", None)

        return {
            "service": service,
            "matches": matches[:limit],
            "stale_filtered_count": stale_filtered,
        }

    def search_runbooks(
        self,
        *,
        service: str,
        keywords: Optional[list[str]] = None,
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        kw_lower = [k.lower() for k in (keywords or []) if k]
        results: list[tuple[int, dict[str, Any]]] = []

        with self._lock:
            snapshot = list(self._runbooks)

        for rb in snapshot:
            score = 0
            if rb.service == service:
                score += 3
            blob = " ".join([rb.title, *rb.symptoms]).lower()
            score += sum(1 for kw in kw_lower if kw in blob)
            if score > 0:
                results.append(
                    (
                        score,
                        {
                            "runbook_id": rb.runbook_id,
                            "title": sanitize_untrusted_text(rb.title, 200),
                            "recommended_steps": [sanitize_untrusted_text(s, 200) for s in rb.recommended_steps],
                            "contraindications": [sanitize_untrusted_text(c, 200) for c in rb.contraindications],
                        },
                    )
                )

        results.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in results[:limit]]
