"""
api/app.py
----------
FastAPI application exposing incident ingestion, workflow orchestration,
checkpointed approval/rejection, execution history, reports, analytics,
health checks, RBAC auth, rate limiting, and SSE live timeline streaming.
"""

from __future__ import annotations

from dataclasses import asdict
import os
import threading
import time
from typing import Any, Optional
import uuid

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from adapters.base import AdapterMode, http_get_json, http_probe_ok, http_request_json, validate_http_url
from adapters.registry import create_adapter_bundle, create_adapter_bundle_from_env, resolve_demo_service_urls_from_env
from api.events import IncidentEventBus
from api.schemas import (
    AlertmanagerWebhookPayload,
    ApprovalActionRequest,
    CreateIncidentRequest,
    DemoFaultToggleRequest,
    DemoTrafficBurstRequest,
    HealthResponse,
    IncidentDetailResponse,
    IncidentSummaryResponse,
    WorkflowStatusResponse,
)
from api.security import (
    AuthConfig,
    AuthPrincipal,
    SlidingWindowRateLimiter,
    make_auth_dependencies,
)
from db.models import IncidentRow
from db.repository import IncidentRepository, PersistentMemoryStore
from db.session import DatabaseManager
from graph import IncidentGraph, build_graph, resume_with_approval
from investigators import get_transitive_downstream_services, service_dependency_depth
from llm_client import BaseLLMClient, get_llm_client
from policy import PolicyConfig
from schemas import TelemetryAlertModel
from state import IncidentStatus, new_incident_state
from tools import SimulationContext, create_simulation_context, is_within_slo


def _row_to_summary(row: IncidentRow) -> IncidentSummaryResponse:
    return IncidentSummaryResponse(
        id=row.id,
        alert_id=row.alert_id,
        thread_id=row.thread_id,
        tenant_id=row.tenant_id,
        service=row.service,
        metric=row.metric,
        value=row.value,
        threshold=row.threshold,
        severity=row.severity,
        status=row.status,
        is_duplicate=row.is_duplicate,
        duplicate_of=row.duplicate_of,
        parent_incident_id=row.parent_incident_id,
        correlation_group_id=row.correlation_group_id,
        correlation_reason=row.correlation_reason,
        retry_count=row.retry_count,
        remediation_loops=row.remediation_loops,
        recovery_duration_ms=row.recovery_duration_ms,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


def _row_to_detail(row: IncidentRow) -> IncidentDetailResponse:
    base = _row_to_summary(row).model_dump()
    return IncidentDetailResponse(
        **base,
        triage=row.triage_json,
        diagnosis=row.diagnosis_json,
        hypotheses=row.hypotheses_json or [],
        remediation_plan=row.remediation_plan_json,
        reflection=row.reflection_json,
        chosen_action=row.chosen_action_json,
        policy_decision=row.policy_decision_json,
        pending_approval=row.pending_approval_json,
        execution_result=row.execution_result_json,
        verification_result=row.verification_result_json,
        escalation_reason=row.escalation_reason,
    )


class IncidentService:
    """Coordinates LangGraph execution, per-thread concurrency locks, DB sync, and SSE events."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        repo: IncidentRepository,
        llm_client: Optional[BaseLLMClient] = None,
        policy_config: Optional[PolicyConfig] = None,
        adapter_mode: AdapterMode = "simulation",
        event_bus: Optional[IncidentEventBus] = None,
    ) -> None:
        self.db = db
        self.repo = repo
        self.llm_client = llm_client or get_llm_client()
        if policy_config is not None:
            self.policy_config = policy_config
        elif adapter_mode == "integration":
            self.policy_config = PolicyConfig(environment="production", require_approval_in_production=True)
        else:
            self.policy_config = PolicyConfig()
        self.adapter_mode = adapter_mode
        self.event_bus = event_bus or IncidentEventBus()
        self.checkpointer = db.create_checkpointer()
        self._thread_locks_guard = threading.Lock()
        self._thread_locks: dict[str, threading.Lock] = {}
        self._bg_worker_lock = threading.Lock()
        # Holds per-incident SimulationContext across pause/resume in simulation mode only.
        self._sim_contexts: dict[str, SimulationContext] = {}

    def _lock_for(self, thread_id: str) -> threading.Lock:
        with self._thread_locks_guard:
            return self._thread_locks.setdefault(thread_id, threading.Lock())

    def _memory_for_tenant(self, tenant_id: str) -> PersistentMemoryStore:
        return PersistentMemoryStore(self.db, tenant_id=tenant_id)

    def _build_tenant_graph(self, tenant_id: str) -> IncidentGraph:
        return build_graph(
            checkpointer=self.checkpointer,
            llm_client=self.llm_client,
            policy_config=self.policy_config,
            adapter_mode=self.adapter_mode,
            memory_store=self._memory_for_tenant(tenant_id),
        )

    def _emit_step_events(self, incident_id: str, chunk: dict[str, Any]) -> None:
        for node_name, update in chunk.items():
            if not isinstance(update, dict):
                continue
            decisions = [
                asdict(d) if not isinstance(d, dict) else d
                for d in (update.get("decisions") or [])
            ]
            tool_calls = [
                {"tool_name": tc.tool_name, "success": tc.success, "latency_ms": tc.latency_ms}
                if not isinstance(tc, dict)
                else {"tool_name": tc.get("tool_name"), "success": tc.get("success")}
                for tc in (update.get("tool_calls") or [])
            ]
            self.event_bus.publish(
                incident_id,
                "node_completed",
                {
                    "node": node_name,
                    "status": update.get("status"),
                    "decisions": decisions,
                    "tool_calls": tool_calls,
                },
            )
            if update.get("status") == IncidentStatus.AWAITING_APPROVAL.value:
                self.event_bus.publish(
                    incident_id,
                    "approval_required",
                    {"pending_approval": update.get("pending_approval")},
                )

    def run_incident(self, incident_id: str, principal: AuthPrincipal) -> IncidentRow:
        row = self.repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

        with self._lock_for(row.thread_id):
            alert_payload = {
                "alert_id": row.alert_id,
                "service": row.service,
                "metric": row.metric,
                "value": row.value,
                "threshold": row.threshold,
                "severity": row.severity,
                "raw_payload": row.raw_payload_json or {},
            }
            graph = self._build_tenant_graph(principal.tenant_id)
            configurable: dict[str, Any] = {"thread_id": row.thread_id}
            if self.adapter_mode == "simulation":
                sim = self._sim_contexts.setdefault(
                    row.thread_id, create_simulation_context(alert=alert_payload)
                )
                configurable["sim_context"] = sim

            self.event_bus.publish(incident_id, "workflow_started", {"thread_id": row.thread_id})
            initial_state = new_incident_state(alert_payload, thread_id=row.thread_id)

            # Pre-check cascading dependency correlation against active/recent downstream incidents.
            downstream_svcs = get_transitive_downstream_services(row.service)
            if downstream_svcs:
                parent_row = self.repo.find_correlated_root_incident(
                    tenant_id=principal.tenant_id,
                    downstream_services=downstream_svcs,
                    exclude_incident_id=row.id,
                )
                if parent_row is not None:
                    initial_state["parent_incident_id"] = parent_row.id
                    initial_state["correlation_group_id"] = parent_row.correlation_group_id or parent_row.id
                    initial_state["correlation_reason"] = (
                        f"Cascading correlation: {row.service} depends downstream on {parent_row.service} "
                        f"(active root incident {parent_row.alert_id}: {parent_row.metric}={parent_row.value})."
                    )

            before_usage = dict(self.llm_client.get_usage())
            t0 = time.perf_counter()
            for chunk in graph.stream(initial_state, config={"configurable": configurable}):
                if isinstance(chunk, dict):
                    self._emit_step_events(incident_id, chunk)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            after_usage = dict(self.llm_client.get_usage())
            llm_meta = self.llm_client.get_metadata()
            run_usage = {
                "provider": llm_meta["provider"],
                "model": llm_meta["model"],
                "is_mock": llm_meta["is_mock"],
                "prompt_tokens": max(0, int(after_usage.get("prompt_tokens", 0)) - int(before_usage.get("prompt_tokens", 0))),
                "completion_tokens": max(0, int(after_usage.get("completion_tokens", 0)) - int(before_usage.get("completion_tokens", 0))),
                "total_tokens": max(0, int(after_usage.get("total_tokens", 0)) - int(before_usage.get("total_tokens", 0))),
                "calls": max(0, int(after_usage.get("calls", 0)) - int(before_usage.get("calls", 0))),
                "workflow_latency_ms": elapsed_ms,
            }

            final_state = dict(graph.get_state({"configurable": {"thread_id": row.thread_id}}).values or {})
            final_state["llm_usage"] = run_usage
            rep_data = final_state.get("incident_report_data")
            if isinstance(rep_data, dict):
                rep_data = dict(rep_data)
                rep_data["llm"] = {"provider": llm_meta["provider"], "model": llm_meta["model"], "is_mock": llm_meta["is_mock"]}
                rep_data["llm_usage"] = run_usage
                final_state["incident_report_data"] = rep_data

            updated = self.repo.sync_workflow_state(
                incident_id=incident_id,
                state=final_state,
                tenant_id=principal.tenant_id,
            )
            self.repo.record_audit_event(
                tenant_id=principal.tenant_id,
                incident_id=incident_id,
                actor=principal.user_id,
                role=principal.role,
                event_type="workflow_executed",
                detail={"final_status": updated.status, "thread_id": row.thread_id, "llm_usage": run_usage},
            )
            self.event_bus.publish(incident_id, "workflow_completed", {"status": updated.status, "llm_usage": run_usage})
            self.event_bus.close_stream(incident_id)
            if updated.parent_incident_id is None and (updated.diagnosis_json or {}).get("category") == "injected_fault":
                self._correlate_recent_upstreams(updated, principal)
            return updated

    def _correlate_recent_upstreams(self, root_row: IncidentRow, principal: AuthPrincipal) -> None:
        """Link recent un-correlated upstream incidents that arrived slightly before a downstream root fault."""
        recent = self.repo.list_incidents(tenant_id=principal.tenant_id, limit=30)
        root_created = root_row.created_at
        if root_created.tzinfo is None:
            from datetime import timezone as _tz
            root_created = root_created.replace(tzinfo=_tz.utc)
        for cand in recent:
            if cand.id == root_row.id or cand.parent_incident_id is not None:
                continue
            if cand.status in ("resolved", "duplicate", "correlated"):
                continue
            if root_row.service not in get_transitive_downstream_services(cand.service):
                continue
            cand_created = cand.created_at
            if cand_created.tzinfo is None:
                from datetime import timezone as _tz
                cand_created = cand_created.replace(tzinfo=_tz.utc)
            if abs((root_created - cand_created).total_seconds()) > 900.0:
                continue
            diag = cand.diagnosis_json or {}
            refs = [str(r) for r in (diag.get("evidence_refs") or [])]
            if any(r.startswith("active_fault:") for r in refs):
                # Candidate has its own active fault; do not suppress it.
                continue
            reason = (
                f"Correlated retroactively to downstream root incident {root_row.alert_id} "
                f"on {root_row.service} within cascade window."
            )
            new_st = "correlated" if root_row.status != "resolved" else cand.status
            self.repo.link_correlated_incident(
                child_id=cand.id,
                parent_incident_id=root_row.id,
                correlation_group_id=root_row.correlation_group_id or root_row.id,
                reason=reason,
                new_status=new_st,
                tenant_id=principal.tenant_id,
            )
            self.repo.record_audit_event(
                tenant_id=principal.tenant_id,
                incident_id=cand.id,
                actor="correlation_engine",
                role="system",
                event_type="incident_correlated",
                detail={"parent_incident_id": root_row.id, "root_service": root_row.service},
            )

    def verify_incident_slo(self, incident_id: str, principal: AuthPrincipal) -> IncidentRow:
        """Independently verify a secondary/correlated incident against live or simulated metrics before closure."""
        row = self.repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

        if self.adapter_mode == "integration":
            bundle = create_adapter_bundle_from_env(mode="integration")
        else:
            sim = self._sim_contexts.get(row.thread_id) or create_simulation_context(
                alert={
                    "alert_id": row.alert_id,
                    "service": row.service,
                    "metric": row.metric,
                    "value": row.value,
                    "threshold": row.threshold,
                    "severity": row.severity,
                    "raw_payload": row.raw_payload_json or {},
                }
            )
            if row.parent_incident_id:
                parent_row = self.repo.get_incident(row.parent_incident_id, tenant_id=principal.tenant_id)
                if parent_row is not None and parent_row.status == "resolved":
                    # Reflect downstream recovery only if simulation metrics allow it; preserve explicit failures.
                    sim.apply_remediation(row.service, "disable_fault", factor=0.2)
            bundle = create_adapter_bundle(mode="simulation", sim_context=sim)

        comparison = "gte" if row.metric == "service_up" else "lte"
        res = bundle.execute(
            agent_role="verification",
            tool_name="verify_slo",
            arguments={
                "service": row.service,
                "metric": row.metric,
                "threshold": float(row.threshold),
                "comparison": comparison,
            },
        )
        ver_data = dict(res.data) if res.data else {
            "service": row.service,
            "metric": row.metric,
            "value": None,
            "threshold": float(row.threshold),
            "comparison": comparison,
            "within_slo": False,
            "mode": self.adapter_mode,
            "source": "error",
            "error": res.error,
        }
        actual_val = ver_data.get("value")
        within_slo = bool(
            res.success
            and ver_data.get("within_slo")
            and actual_val is not None
            and is_within_slo(float(actual_val), float(row.threshold), comparison=comparison)
        )
        reasoning = (
            f"Independent secondary verification for {row.service}: {row.metric}={actual_val} vs "
            f"threshold {row.threshold} (within_slo={within_slo}, source={ver_data.get('source')})."
        )
        label = "resolved" if within_slo else f"verification pending/failed ({row.metric}={actual_val})"
        updated = self.repo.record_independent_verification(
            incident_id=row.id,
            tenant_id=principal.tenant_id,
            verification_result=ver_data,
            resolved=within_slo,
            decision_reasoning=reasoning,
            decision_label=label,
            tool_latency_ms=res.latency_ms,
            note=None if within_slo else (
                f"Secondary incident remains unclosed: {row.metric}={actual_val} still breaches SLO {row.threshold}."
            ),
        )
        self.repo.record_audit_event(
            tenant_id=principal.tenant_id,
            incident_id=row.id,
            actor=principal.user_id,
            role=principal.role,
            event_type="secondary_verification",
            detail={"within_slo": within_slo, "observed_value": actual_val, "threshold": row.threshold},
        )
        assert updated is not None
        return updated

    def _verify_correlated_children(self, parent_row: IncidentRow, principal: AuthPrincipal) -> list[IncidentRow]:
        children = self.repo.list_correlated_children(
            parent_incident_id=parent_row.id,
            tenant_id=principal.tenant_id,
            status_filter="correlated",
        )
        verified: list[IncidentRow] = []
        for child in children:
            verified.append(self.verify_incident_slo(child.id, principal))
        return verified

    def decide_approval(
        self,
        incident_id: str,
        *,
        approved: bool,
        reason: str,
        principal: AuthPrincipal,
    ) -> IncidentRow:
        row = self.repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        if row.status != IncidentStatus.AWAITING_APPROVAL.value:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Incident is not awaiting approval (status={row.status}).",
            )

        with self._lock_for(row.thread_id):
            graph = self._build_tenant_graph(principal.tenant_id)
            configurable: dict[str, Any] = {"thread_id": row.thread_id}
            if self.adapter_mode == "simulation" and row.thread_id in self._sim_contexts:
                configurable["sim_context"] = self._sim_contexts[row.thread_id]

            try:
                before_usage = dict(self.llm_client.get_usage())
                t0 = time.perf_counter()
                resumed_state = dict(
                    resume_with_approval(
                        graph,
                        row.thread_id,
                        approved=approved,
                        approver=principal.user_id,
                        reason=reason,
                        config={"configurable": configurable},
                    )
                    or {}
                )
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                after_usage = dict(self.llm_client.get_usage())
                llm_meta = self.llm_client.get_metadata()
                delta_usage = {
                    "provider": llm_meta["provider"],
                    "model": llm_meta["model"],
                    "is_mock": llm_meta["is_mock"],
                    "prompt_tokens": max(0, int(after_usage.get("prompt_tokens", 0)) - int(before_usage.get("prompt_tokens", 0))),
                    "completion_tokens": max(0, int(after_usage.get("completion_tokens", 0)) - int(before_usage.get("completion_tokens", 0))),
                    "total_tokens": max(0, int(after_usage.get("total_tokens", 0)) - int(before_usage.get("total_tokens", 0))),
                    "calls": max(0, int(after_usage.get("calls", 0)) - int(before_usage.get("calls", 0))),
                    "approval_resume_latency_ms": elapsed_ms,
                }
                rep_data = resumed_state.get("incident_report_data")
                if isinstance(rep_data, dict):
                    rep_data = dict(rep_data)
                    prior_usage = rep_data.get("llm_usage") or {}
                    rep_data["llm"] = {"provider": llm_meta["provider"], "model": llm_meta["model"], "is_mock": llm_meta["is_mock"]}
                    rep_data["llm_usage"] = {
                        "provider": llm_meta["provider"],
                        "model": llm_meta["model"],
                        "is_mock": llm_meta["is_mock"],
                        "prompt_tokens": int(prior_usage.get("prompt_tokens", 0)) + delta_usage["prompt_tokens"],
                        "completion_tokens": int(prior_usage.get("completion_tokens", 0)) + delta_usage["completion_tokens"],
                        "total_tokens": int(prior_usage.get("total_tokens", 0)) + delta_usage["total_tokens"],
                        "calls": int(prior_usage.get("calls", 0)) + delta_usage["calls"],
                        "approval_resume_latency_ms": elapsed_ms,
                    }
                    resumed_state["incident_report_data"] = rep_data
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

            updated = self.repo.sync_workflow_state(
                incident_id=incident_id,
                state=resumed_state,
                tenant_id=principal.tenant_id,
            )
            self.repo.record_audit_event(
                tenant_id=principal.tenant_id,
                incident_id=incident_id,
                actor=principal.user_id,
                role=principal.role,
                event_type="approval_recorded",
                detail={"approved": approved, "reason": reason, "final_status": updated.status},
            )
            self.event_bus.publish(
                incident_id,
                "approval_resolved",
                {"approved": approved, "approver": principal.user_id, "status": updated.status},
            )
            self.event_bus.close_stream(incident_id)
            if updated.status == "resolved":
                self._verify_correlated_children(updated, principal)
            return updated


def create_app(
    *,
    database_url: Optional[str] = None,
    db_manager: Optional[DatabaseManager] = None,
    llm_client: Optional[BaseLLMClient] = None,
    policy_config: Optional[PolicyConfig] = None,
    adapter_mode: AdapterMode = "simulation",
    auth_config: Optional[AuthConfig] = None,
    rate_limiter: Optional[SlidingWindowRateLimiter] = None,
    cors_origins: Optional[list[str]] = None,
) -> FastAPI:
    db = db_manager or DatabaseManager(database_url=database_url)
    db.init_db()
    repo = IncidentRepository(db)
    auth = auth_config or AuthConfig()
    limiter = rate_limiter or SlidingWindowRateLimiter()
    service = IncidentService(
        db=db,
        repo=repo,
        llm_client=llm_client,
        policy_config=policy_config,
        adapter_mode=adapter_mode,
    )

    _, require_role = make_auth_dependencies(auth, limiter)
    require_viewer = require_role("viewer")
    require_operator = require_role("operator")

    app = FastAPI(
        title="Autonomous Incident Response Agent API",
        version="0.3.0",
        description="Production API for multi-agent SRE incident investigation, policy-gated remediation, and verification.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins or ["http://localhost:5173", "http://localhost:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.db = db
    app.state.repo = repo
    app.state.service = service

    @app.get("/health", response_model=HealthResponse)
    def health():
        db_health = db.health_check()
        llm_meta = service.llm_client.get_metadata() if hasattr(service.llm_client, "get_metadata") else {
            "provider": getattr(service.llm_client, "provider_name", "unknown"),
            "model": getattr(service.llm_client, "model_name", "unknown"),
            "is_mock": getattr(service.llm_client, "provider_name", "") == "mock",
        }
        return HealthResponse(
            status="ok" if db_health.get("status") == "ok" else "degraded",
            database=db_health,
            adapter_mode=adapter_mode,
            checkpointer_type=type(service.checkpointer).__name__,
            llm=llm_meta,
        )

    @app.post("/incidents", response_model=IncidentDetailResponse, status_code=status.HTTP_201_CREATED)
    def create_incident(
        body: CreateIncidentRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        alert_dict = body.alert.model_dump()
        thread_id = str(uuid.uuid4())
        row = repo.create_incident(
            alert=alert_dict,
            thread_id=thread_id,
            tenant_id=principal.tenant_id,
        )
        repo.record_audit_event(
            tenant_id=principal.tenant_id,
            incident_id=row.id,
            actor=principal.user_id,
            role=principal.role,
            event_type="incident_created",
            detail={"alert_id": row.alert_id, "service": row.service},
        )
        if body.auto_run:
            row = service.run_incident(row.id, principal)
        return _row_to_detail(row)

    @app.post("/webhooks/alerts", response_model=IncidentDetailResponse, status_code=status.HTTP_201_CREATED)
    async def ingest_webhook_alert(
        request: Request,
        x_webhook_signature: Optional[str] = Header(default=None),
        principal: AuthPrincipal = Depends(require_operator),
    ):
        raw_bytes = await request.body()
        auth.verify_webhook_signature(raw_bytes, x_webhook_signature)
        payload = await request.json()
        alert_model = TelemetryAlertModel.model_validate(payload.get("alert", payload))
        auto_run = bool(payload.get("auto_run", True))
        row = repo.create_incident(
            alert=alert_model.model_dump(),
            thread_id=str(uuid.uuid4()),
            tenant_id=principal.tenant_id,
        )
        if auto_run:
            row = await run_in_threadpool(service.run_incident, row.id, principal)
        return _row_to_detail(row)

    @app.get("/incidents", response_model=list[IncidentSummaryResponse])
    def list_incidents(
        status_filter: Optional[str] = Query(default=None, alias="status"),
        severity: Optional[str] = Query(default=None),
        service_name: Optional[str] = Query(default=None, alias="service"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        rows = repo.list_incidents(
            tenant_id=principal.tenant_id,
            status=status_filter,
            severity=severity,
            service=service_name,
            limit=limit,
            offset=offset,
        )
        return [_row_to_summary(r) for r in rows]

    @app.get("/incidents/{incident_id}", response_model=IncidentDetailResponse)
    def get_incident(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        row = repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        return _row_to_detail(row)

    @app.post("/incidents/{incident_id}/run", response_model=IncidentDetailResponse)
    def run_incident(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        row = service.run_incident(incident_id, principal)
        return _row_to_detail(row)

    @app.get("/incidents/{incident_id}/status", response_model=WorkflowStatusResponse)
    def get_workflow_status(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        row = repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        return WorkflowStatusResponse(
            incident_id=row.id,
            thread_id=row.thread_id,
            status=row.status,
            remediation_loops=row.remediation_loops,
            retry_count=row.retry_count,
            pending_approval=row.pending_approval_json,
            escalation_reason=row.escalation_reason,
        )

    @app.get("/incidents/{incident_id}/history")
    def get_incident_history(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        hist = repo.get_incident_history(incident_id, tenant_id=principal.tenant_id)
        if hist is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        return hist

    @app.post("/incidents/{incident_id}/approve", response_model=IncidentDetailResponse)
    def approve_incident(
        incident_id: str,
        body: ApprovalActionRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        row = service.decide_approval(
            incident_id,
            approved=True,
            reason=body.reason,
            principal=principal,
        )
        return _row_to_detail(row)

    @app.post("/incidents/{incident_id}/reject", response_model=IncidentDetailResponse)
    def reject_incident(
        incident_id: str,
        body: ApprovalActionRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        row = service.decide_approval(
            incident_id,
            approved=False,
            reason=body.reason,
            principal=principal,
        )
        return _row_to_detail(row)

    @app.post("/incidents/{incident_id}/verify", response_model=IncidentDetailResponse)
    def verify_secondary_incident(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        row = service.verify_incident_slo(incident_id, principal)
        return _row_to_detail(row)

    @app.get("/incidents/{incident_id}/remediations")
    def get_remediations(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        items = repo.get_remediations(incident_id, tenant_id=principal.tenant_id)
        if items is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        return {"incident_id": incident_id, "remediations": items}

    @app.get("/incidents/{incident_id}/report")
    def get_report(
        incident_id: str,
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        rep = repo.get_report(incident_id, tenant_id=principal.tenant_id)
        if rep is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident report not yet available.")
        return rep

    @app.get("/analytics")
    def get_analytics(principal: AuthPrincipal = Depends(require_viewer)):
        return repo.get_analytics(tenant_id=principal.tenant_id)

    @app.get("/incidents/{incident_id}/events")
    def stream_incident_events(
        incident_id: str,
        follow: bool = Query(default=False),
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        row = repo.get_incident(incident_id, tenant_id=principal.tenant_id)
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
        return StreamingResponse(
            service.event_bus.subscribe_sse(incident_id, include_history=True, follow=follow),
            media_type="text/event-stream",
        )

    @app.post("/webhooks/alertmanager", status_code=status.HTTP_201_CREATED)
    async def ingest_alertmanager_webhook(
        request: Request,
        background_tasks: BackgroundTasks,
        background: bool = Query(default=False),
        x_webhook_signature: Optional[str] = Header(default=None),
        principal: AuthPrincipal = Depends(require_operator),
    ):
        """
        Receive Prometheus Alertmanager v4 webhook payloads, normalize firing alerts
        into `TelemetryAlertModel`, deduplicate, persist, and run investigation.
        Pass `?background=true` (configured for live Alertmanager) to acknowledge
        immediately and run workflows sequentially off the event loop.
        """
        raw_bytes = await request.body()
        auth.verify_webhook_signature(raw_bytes, x_webhook_signature)
        raw_json = await request.json()
        payload = AlertmanagerWebhookPayload.model_validate(raw_json)

        created_rows: list[IncidentRow] = []
        created_incidents: list[IncidentDetailResponse] = []
        ignored_resolved = 0
        deduped_existing = 0

        # Order firing alerts topological leaf-first so downstream root faults are analyzed before upstream cascades.
        firing_items: list[tuple[int, int, Any]] = []
        for idx, item in enumerate(payload.alerts):
            if item.status.lower() != "firing":
                ignored_resolved += 1
                continue
            merged_labels = {**payload.commonLabels, **item.labels}
            svc_name = merged_labels.get("service") or merged_labels.get("job") or "unknown-service"
            firing_items.append((service_dependency_depth(svc_name), idx, item))
        firing_items.sort(key=lambda tup: (tup[0], tup[1]))

        for _, idx, item in firing_items:
            labels = {**payload.commonLabels, **item.labels}
            ann = {**payload.commonAnnotations, **item.annotations}
            svc = labels.get("service") or labels.get("job") or "unknown-service"
            metric = labels.get("metric") or labels.get("alertname") or "error_rate_pct"
            raw_sev = str(labels.get("severity", "high")).lower()
            sev = raw_sev if raw_sev in ("low", "medium", "high", "critical") else "high"
            try:
                val = float(ann.get("value", 100.0 if metric == "error_rate_pct" else 1.0))
            except ValueError:
                val = 1.0
            try:
                thr = float(ann.get("threshold", 5.0 if metric == "error_rate_pct" else (500.0 if metric == "p99_latency_ms" else 1.0)))
            except ValueError:
                thr = 5.0

            alert_id = f"AM-{(item.fingerprint or uuid.uuid4().hex[:8])[:12]}-{idx}"
            if background:
                existing_row = repo.get_incident_by_alert_or_id(alert_id, tenant_id=principal.tenant_id)
                if existing_row is not None and existing_row.status not in ("resolved", "escalated", "failed", "duplicate"):
                    deduped_existing += 1
                    created_incidents.append(_row_to_detail(existing_row))
                    continue

            alert_model = TelemetryAlertModel(
                alert_id=alert_id,
                service=svc,
                metric=metric,
                value=val,
                threshold=thr,
                severity=sev,  # type: ignore[arg-type]
                raw_payload={
                    "source": "alertmanager",
                    "receiver": payload.receiver,
                    "alertname": labels.get("alertname"),
                    "fingerprint": item.fingerprint,
                    "startsAt": item.startsAt,
                    "labels": labels,
                    "annotations": ann,
                },
            )
            row = repo.create_incident(
                alert=alert_model.model_dump(),
                thread_id=str(uuid.uuid4()),
                tenant_id=principal.tenant_id,
            )
            repo.record_audit_event(
                tenant_id=principal.tenant_id,
                incident_id=row.id,
                actor=principal.user_id,
                role=principal.role,
                event_type="alertmanager_webhook_ingested",
                detail={"alertname": labels.get("alertname"), "service": svc, "fingerprint": item.fingerprint},
            )
            created_rows.append(row)

        if payload.auto_run and created_rows:
            if background:
                scheduled = [(r.id, service_dependency_depth(r.service)) for r in created_rows]

                def _run_batch_sequentially() -> None:
                    # Stagger upstream callers slightly so leaf root services acquire _bg_worker_lock first.
                    max_depth = min((d for _, d in scheduled), default=0)
                    if max_depth > 0:
                        time.sleep(min(2.5, max_depth * 0.75))
                    with service._bg_worker_lock:
                        for inc_id, _ in scheduled:
                            try:
                                service.run_incident(inc_id, principal)
                            except Exception as exc:
                                import logging as _logging
                                _logging.getLogger("api.webhook").exception(
                                    "Background run_incident failed for %s", inc_id
                                )
                                try:
                                    service.repo.record_audit_event(
                                        tenant_id=principal.tenant_id,
                                        incident_id=inc_id,
                                        actor="webhook_background_worker",
                                        role="system",
                                        event_type="background_run_failed",
                                        detail={"error": str(exc)},
                                    )
                                except Exception:
                                    pass

                background_tasks.add_task(_run_batch_sequentially)
                created_incidents.extend(_row_to_detail(r) for r in created_rows)
            else:
                for row in created_rows:
                    updated_row = await run_in_threadpool(service.run_incident, row.id, principal)
                    created_incidents.append(_row_to_detail(updated_row))
        else:
            created_incidents.extend(_row_to_detail(r) for r in created_rows)

        return {
            "receiver": payload.receiver,
            "processed_firing": len(created_incidents),
            "ignored_resolved": ignored_resolved,
            "deduped_existing": deduped_existing,
            "background": background,
            "incidents": [inc.model_dump() for inc in created_incidents],
        }

    def _probe_monitoring_endpoint(
        url: Optional[str],
        path: str,
        label: str,
        token: Optional[str] = None,
        *,
        expect_json: bool = True,
    ) -> dict[str, Any]:
        if not url:
            return {"configured": False, "status": "not_configured", "url": None}
        try:
            base = validate_http_url(url, label)
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            if expect_json:
                http_get_json(f"{base}{path}", headers=headers, timeout_s=2.0)
            else:
                http_probe_ok(f"{base}{path}", headers=headers, timeout_s=2.0)
            return {"configured": True, "status": "connected", "url": base}
        except Exception as exc:
            return {"configured": True, "status": "unreachable", "url": url, "error": str(exc)}

    @app.get("/demo/monitoring/status")
    def get_demo_monitoring_status(principal: AuthPrincipal = Depends(require_viewer)):
        return {
            "adapter_mode": adapter_mode,
            "prometheus": _probe_monitoring_endpoint(
                os.environ.get("PROMETHEUS_URL"), "/api/v1/status/config", "PROMETHEUS_URL", os.environ.get("PROMETHEUS_TOKEN")
            ),
            "loki": _probe_monitoring_endpoint(
                os.environ.get("LOKI_URL"), "/ready", "LOKI_URL", os.environ.get("LOKI_TOKEN"), expect_json=False
            ),
            "alertmanager": _probe_monitoring_endpoint(
                os.environ.get("ALERTMANAGER_URL"), "/api/v2/status", "ALERTMANAGER_URL"
            ),
            "grafana": _probe_monitoring_endpoint(
                os.environ.get("GRAFANA_URL"), "/api/health", "GRAFANA_URL", os.environ.get("GRAFANA_API_TOKEN")
            ),
        }

    @app.get("/demo/status")
    def get_demo_environment_status(principal: AuthPrincipal = Depends(require_viewer)):
        service_urls = resolve_demo_service_urls_from_env()
        services: dict[str, Any] = {}
        for svc, raw_url in service_urls.items():
            try:
                base = validate_http_url(raw_url, svc)
                telemetry = http_get_json(f"{base}/admin/telemetry", timeout_s=2.0)
                faults = http_get_json(f"{base}/admin/faults", timeout_s=2.0)
                services[svc] = {
                    "configured": True,
                    "reachable": True,
                    "url": base,
                    "status": "unhealthy" if telemetry.get("service_up") == 0 else (
                        "degraded" if faults.get("active_faults") else "ok"
                    ),
                    "active_faults": faults.get("active_faults", []),
                    "telemetry": telemetry,
                }
            except Exception as exc:
                services[svc] = {
                    "configured": True,
                    "reachable": False,
                    "url": raw_url,
                    "status": "unreachable",
                    "error": str(exc),
                }
        return {
            "configured": bool(service_urls),
            "adapter_mode": adapter_mode,
            "services": services,
        }

    @app.post("/demo/faults/enable")
    def enable_demo_fault(
        body: DemoFaultToggleRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        service_urls = resolve_demo_service_urls_from_env()
        raw_url = service_urls.get(body.service)
        if not raw_url:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Demo service '{body.service}' is not configured in service URLs.",
            )
        if not body.fault_type:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="fault_type is required.")
        base = validate_http_url(raw_url, body.service)
        tok = os.environ.get("DEMO_CONTROL_TOKEN") or (
            "dev-demo-control-token" if os.environ.get("APP_ENV", "development").lower() != "production" else None
        )
        headers = {"Authorization": f"Bearer {tok}"} if tok else {}
        resp = http_request_json(
            f"{base}/admin/faults/enable",
            method="POST",
            headers=headers,
            body={
                "fault_type": body.fault_type,
                "delay_ms": body.delay_ms,
                "error_rate": body.error_rate,
                "reason": body.reason,
            },
            timeout_s=4.0,
        )
        repo.record_audit_event(
            tenant_id=principal.tenant_id,
            incident_id=None,
            actor=principal.user_id,
            role=principal.role,
            event_type="demo_fault_enabled",
            detail={"service": body.service, "fault_type": body.fault_type, "delay_ms": body.delay_ms},
        )
        return resp

    @app.post("/demo/faults/disable")
    def disable_demo_fault(
        body: DemoFaultToggleRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        service_urls = resolve_demo_service_urls_from_env()
        raw_url = service_urls.get(body.service)
        if not raw_url:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Demo service '{body.service}' is not configured in service URLs.",
            )
        base = validate_http_url(raw_url, body.service)
        tok = os.environ.get("DEMO_CONTROL_TOKEN") or (
            "dev-demo-control-token" if os.environ.get("APP_ENV", "development").lower() != "production" else None
        )
        headers = {"Authorization": f"Bearer {tok}"} if tok else {}
        resp = http_request_json(
            f"{base}/admin/faults/disable",
            method="POST",
            headers=headers,
            body={"fault_type": body.fault_type, "reason": body.reason},
            timeout_s=4.0,
        )
        repo.record_audit_event(
            tenant_id=principal.tenant_id,
            incident_id=None,
            actor=principal.user_id,
            role=principal.role,
            event_type="demo_fault_disabled",
            detail={"service": body.service, "fault_type": body.fault_type},
        )
        return resp

    @app.post("/demo/traffic/burst")
    def trigger_demo_traffic_burst(
        body: DemoTrafficBurstRequest,
        principal: AuthPrincipal = Depends(require_operator),
    ):
        service_urls = resolve_demo_service_urls_from_env()
        gw = service_urls.get("api-gateway")
        if not gw:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API_GATEWAY_URL / api-gateway is not configured.",
            )
        base = validate_http_url(gw, "api-gateway")
        skus = ("sku-laptop", "sku-headphones", "sku-keyboard")
        ok = 0
        failed = 0
        errors: list[str] = []
        for i in range(body.requests):
            try:
                is_write = (i / max(1, body.requests)) < body.write_ratio
                if is_write:
                    http_request_json(
                        f"{base}/orders",
                        method="POST",
                        body={"sku": skus[i % len(skus)], "quantity": 1},
                        timeout_s=6.0,
                    )
                else:
                    http_get_json(f"{base}/inventory", timeout_s=6.0)
                ok += 1
            except Exception as exc:
                failed += 1
                if len(errors) < 5:
                    errors.append(str(exc))
        return {"gateway": base, "requests": body.requests, "succeeded": ok, "failed": failed, "sample_errors": errors}

    @app.get("/demo/logs")
    def get_demo_logs(
        service_name: str = Query(default="payment-service", alias="service"),
        limit: int = Query(default=30, ge=1, le=100),
        principal: AuthPrincipal = Depends(require_viewer),
    ):
        loki_url = os.environ.get("LOKI_URL")
        if not loki_url:
            return {
                "configured": False,
                "status": "not_configured",
                "service": service_name,
                "lines": [],
                "source": "loki",
            }
        try:
            base = validate_http_url(loki_url, "LOKI_URL")
            token = os.environ.get("LOKI_TOKEN")
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            logql = f'{{service="{service_name}"}}'
            from urllib.parse import urlencode

            payload = http_get_json(
                f"{base}/loki/api/v1/query_range?{urlencode({'query': logql, 'limit': limit})}",
                headers=headers,
                timeout_s=3.0,
            )
            streams = (payload.get("data") or {}).get("result") or []
            lines = [entry[1] for stream in streams for entry in stream.get("values", []) if len(entry) >= 2]
            return {
                "configured": True,
                "status": "connected",
                "service": service_name,
                "query": logql,
                "lines": lines[-limit:],
                "source": "loki",
            }
        except Exception as exc:
            return {
                "configured": True,
                "status": "unreachable",
                "service": service_name,
                "lines": [],
                "error": str(exc),
                "source": "loki",
            }

    return app
