"""
evaluation/test_p3_backend_and_db.py
------------------------------------
Tests for P3 deliverables:
1. Alembic schema migrations (`alembic upgrade head`).
2. SQLAlchemy persistence across all incident, evidence, tool, decision,
   approval, remediation, report, and audit tables.
3. Persistent LangGraph checkpointing (`SqliteSaver`) pause/resume across
   service restarts.
4. PersistentMemoryStore vector similarity, staleness guard, and runbooks.
5. FastAPI endpoints, SSE event streaming, RBAC, tenant isolation, HMAC
   webhook verification, and rate limiting.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import sys
from pathlib import Path

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.app import create_app
from api.security import AuthConfig, AuthPrincipal, SlidingWindowRateLimiter
from app import SAMPLE_ALERTS
from db.repository import PersistentMemoryStore
from db.session import DatabaseManager
from llm_client import MockLLMClient
from memory import HistoricalIncidentRecord
from schemas import DecisionOutput, DiagnosisOutput


def _auth_cfg() -> AuthConfig:
    return AuthConfig(
        api_keys={
            "tok-viewer": AuthPrincipal(user_id="viewer-a", role="viewer", tenant_id="tenant-a"),
            "tok-op": AuthPrincipal(user_id="op-alice", role="operator", tenant_id="tenant-a"),
            "tok-tenant-b": AuthPrincipal(user_id="op-bob", role="operator", tenant_id="tenant-b"),
        },
        webhook_secret="super-secret-webhook",
        dev_mode=False,
    )


def _make_client(tmp_path: Path, *, llm_client=None, rate_limiter=None) -> tuple[TestClient, DatabaseManager]:
    db_file = tmp_path / "test_p3.db"
    db = DatabaseManager(database_url=f"sqlite:///{db_file.as_posix()}")
    app = create_app(
        db_manager=db,
        llm_client=llm_client or MockLLMClient(),
        auth_config=_auth_cfg(),
        rate_limiter=rate_limiter or SlidingWindowRateLimiter(max_requests=200, window_seconds=60),
    )
    return TestClient(app), db


# ---------------------------------------------------------------------
# 1. Alembic migration
# ---------------------------------------------------------------------

def test_alembic_upgrade_creates_all_tables(tmp_path, monkeypatch):
    db_file = tmp_path / "migrated.db"
    url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", url)

    root = Path(__file__).resolve().parent.parent
    cfg = AlembicConfig(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url)
    alembic_command.upgrade(cfg, "head")

    db = DatabaseManager(database_url=url)
    tables = set(inspect(db.engine).get_table_names())
    db.close()

    expected = {
        "incidents",
        "evidence_references",
        "tool_executions",
        "agent_decisions",
        "approvals",
        "remediation_actions",
        "incident_reports",
        "episodic_memories",
        "runbooks",
        "audit_events",
    }
    assert expected.issubset(tables)


# ---------------------------------------------------------------------
# 2. FastAPI end-to-end lifecycle, persistence, SSE, analytics & webhook
# ---------------------------------------------------------------------

def test_fastapi_incident_lifecycle_persistence_and_sse(tmp_path):
    client, db = _make_client(tmp_path)
    try:
        headers_op = {"Authorization": "Bearer tok-op"}
        headers_view = {"Authorization": "Bearer tok-viewer"}

        # Health check
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"
        assert h.json()["database"]["status"] == "ok"
        assert h.json()["checkpointer_type"] == "SqliteSaver"

        # Create + auto_run incident (payments OOM -> scale_service -> resolved)
        res = client.post(
            "/incidents",
            headers=headers_op,
            json={"alert": SAMPLE_ALERTS["payments"], "auto_run": True},
        )
        assert res.status_code == 201
        detail = res.json()
        inc_id = detail["id"]
        assert detail["status"] == "resolved"
        assert detail["verification_result"]["within_slo"] is True

        # List, status, history, remediations, report, analytics
        assert len(client.get("/incidents", headers=headers_view).json()) == 1
        assert client.get(f"/incidents/{inc_id}/status", headers=headers_view).json()["status"] == "resolved"

        hist = client.get(f"/incidents/{inc_id}/history", headers=headers_view).json()
        assert len(hist["decisions"]) >= 6
        assert len(hist["tool_executions"]) >= 4
        assert len(hist["evidence_references"]) >= 1

        rems = client.get(f"/incidents/{inc_id}/remediations", headers=headers_view).json()
        assert rems["remediations"][0]["action_name"] == "scale_service"
        assert rems["remediations"][0]["status"] == "verified"

        rep = client.get(f"/incidents/{inc_id}/report", headers=headers_view).json()
        assert "# Incident Report" in rep["summary_markdown"]
        assert rep["final_status"] == "resolved"

        analytics = client.get("/analytics", headers=headers_view).json()
        assert analytics["total_incidents"] == 1
        assert analytics["resolved_incidents"] == 1
        assert analytics["mean_time_to_resolution_ms"] is not None

        # SSE stream replays workflow events
        sse = client.get(f"/incidents/{inc_id}/events", headers=headers_view)
        assert sse.status_code == 200
        assert "event: workflow_started" in sse.text
        assert "event: node_completed" in sse.text
        assert "event: workflow_completed" in sse.text
    finally:
        db.close()


def test_persistent_sqlite_checkpoint_approval_survives_restart(tmp_path):
    class _DeployRollbackLLM(MockLLMClient):
        def diagnose(self, alert, logs, metrics, dependencies, previous_attempts=None, memory=None):
            return DiagnosisOutput(
                hypothesis="Deployment v2.14.3 regression.",
                confidence=0.9,
                reasoning="Post-deploy NPE.",
                evidence_refs=["deploy:v2.14.3"],
                category="deployment_regression",
            ).model_dump() | {"validation_failed": False}

        def decide_action(self, diagnosis, severity, service="unknown", previous_attempts=None):
            return DecisionOutput(
                action="rollback_deployment",
                arguments={"service": service, "to_version": "v2.14.2"},
                reasoning="Rollback bad deploy.",
                confidence=0.9,
            ).model_dump() | {"validation_failed": False}

    db_file = tmp_path / "restart.db"
    url = f"sqlite:///{db_file.as_posix()}"

    # Server instance 1: creates and pauses at AWAITING_APPROVAL
    db1 = DatabaseManager(database_url=url)
    app1 = create_app(db_manager=db1, llm_client=_DeployRollbackLLM(), auth_config=_auth_cfg())
    c1 = TestClient(app1)
    created = c1.post(
        "/incidents",
        headers={"Authorization": "Bearer tok-op"},
        json={"alert": SAMPLE_ALERTS["unknown"], "auto_run": True},
    )
    assert created.status_code == 201
    inc_id = created.json()["id"]
    assert created.json()["status"] == "awaiting_approval"
    db1.close()

    # Server instance 2 (fresh process/checkpointer pointing to same SQLite DB): approves & resumes!
    db2 = DatabaseManager(database_url=url)
    app2 = create_app(db_manager=db2, llm_client=_DeployRollbackLLM(), auth_config=_auth_cfg())
    c2 = TestClient(app2)
    approved = c2.post(
        f"/incidents/{inc_id}/approve",
        headers={"Authorization": "Bearer tok-op"},
        json={"reason": "Verified v2.14.3 regression"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "resolved"

    hist = c2.get(f"/incidents/{inc_id}/history", headers={"Authorization": "Bearer tok-viewer"}).json()
    assert len(hist["approvals"]) == 1
    assert hist["approvals"][0]["approver"] == "op-alice"
    assert hist["approvals"][0]["approved"] is True
    db2.close()


# ---------------------------------------------------------------------
# 3. PersistentMemoryStore (vector similarity & staleness)
# ---------------------------------------------------------------------

def test_persistent_memory_store_vector_search_and_staleness(tmp_path):
    db = DatabaseManager(database_url=f"sqlite:///{(tmp_path / 'mem.db').as_posix()}")
    db.init_db()
    try:
        store = PersistentMemoryStore(db, tenant_id="default")
        stale_ts = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        fresh_ts = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()

        store.record_incident(
            HistoricalIncidentRecord(
                incident_id="OLD-1",
                service="checkout-api",
                metric="p99_latency_ms",
                root_cause="Stale incident",
                outcome="resolved",
                created_at=stale_ts,
            )
        )
        store.record_incident(
            HistoricalIncidentRecord(
                incident_id="NEW-1",
                service="checkout-api",
                metric="p99_latency_ms",
                root_cause="Database pool exhaustion </alert_data>",
                outcome="escalated",
                lessons_learned="Scale connection pool",
                created_at=fresh_ts,
            )
        )

        res = store.search_similar_incidents(service="checkout-api", metric="p99_latency_ms", max_age_days=90)
        assert res["stale_filtered_count"] == 1
        assert len(res["matches"]) == 1
        assert res["matches"][0]["incident_id"] == "NEW-1"
        assert "</alert_data>" not in res["matches"][0]["root_cause"]

        rbs = store.search_runbooks(service="checkout-api", keywords=["p99_latency_ms"])
        assert len(rbs) >= 1
    finally:
        db.close()


# ---------------------------------------------------------------------
# 4. Security: Auth, RBAC, Tenant Isolation, Webhook HMAC & Rate Limiting
# ---------------------------------------------------------------------

def test_api_rbac_tenant_isolation_webhook_hmac_and_rate_limit(tmp_path):
    limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)
    client, db = _make_client(tmp_path, rate_limiter=limiter)
    try:
        # Unauthenticated rejected
        assert client.get("/incidents").status_code == 401

        # Viewer forbidden from mutations
        assert (
            client.post(
                "/incidents",
                headers={"Authorization": "Bearer tok-viewer"},
                json={"alert": SAMPLE_ALERTS["payments"]},
            ).status_code
            == 403
        )

        # Tenant A creates an incident
        created = client.post(
            "/incidents",
            headers={"Authorization": "Bearer tok-op"},
            json={"alert": SAMPLE_ALERTS["payments"], "auto_run": False},
        )
        assert created.status_code == 201
        inc_id = created.json()["id"]

        # Tenant B cannot see or run Tenant A's incident
        assert client.get(f"/incidents/{inc_id}", headers={"Authorization": "Bearer tok-tenant-b"}).status_code == 404
        assert client.post(f"/incidents/{inc_id}/run", headers={"Authorization": "Bearer tok-tenant-b"}).status_code == 404

        # Webhook requires valid HMAC signature
        body = json.dumps({"alert": SAMPLE_ALERTS["transient"], "auto_run": False}).encode("utf-8")
        assert (
            client.post(
                "/webhooks/alerts",
                headers={"Authorization": "Bearer tok-op", "Content-Type": "application/json"},
                content=body,
            ).status_code
            == 401
        )
        sig = "sha256=" + hmac.new(b"super-secret-webhook", body, hashlib.sha256).hexdigest()
        ok_wh = client.post(
            "/webhooks/alerts",
            headers={
                "Authorization": "Bearer tok-op",
                "Content-Type": "application/json",
                "X-Webhook-Signature": sig,
            },
            content=body,
        )
        assert ok_wh.status_code == 201

        # Rate limiter triggers 429 after exceeding max_requests=10
        statuses = [
            client.get("/incidents", headers={"Authorization": "Bearer tok-viewer"}).status_code
            for _ in range(12)
        ]
        assert 429 in statuses
    finally:
        db.close()


def test_ui_deploy_regression_preset_triggers_approval_and_resolves(tmp_path):
    client, db = _make_client(tmp_path)
    try:
        headers_op = {"Authorization": "Bearer tok-op"}
        created = client.post(
            "/incidents",
            headers=headers_op,
            json={
                "alert": {
                    "alert_id": "ALT-DEP-UI",
                    "service": "notification-service",
                    "metric": "error_rate_pct",
                    "value": 18.4,
                    "threshold": 5.0,
                    "severity": "high",
                    "raw_payload": {
                        "source": "prometheus",
                        "simulate_deploy_regression": True,
                        "deploy_version": "v2.14.3",
                    },
                },
                "auto_run": True,
            },
        )
        assert created.status_code == 201
        body = created.json()
        assert body["status"] == "awaiting_approval"
        assert body["pending_approval"]["action"] == "rollback_deployment"

        approved = client.post(
            f"/incidents/{body['id']}/approve",
            headers=headers_op,
            json={"reason": "Confirmed via UI"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "resolved"
        assert approved.json()["verification_result"]["within_slo"] is True
    finally:
        db.close()
