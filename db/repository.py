"""
db/repository.py
----------------
Transactional persistence repository (`IncidentRepository`) and persistent
vector-enabled episodic memory (`PersistentMemoryStore`) compatible with both
PostgreSQL+pgvector and local SQLite.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import math
import re
from typing import Any, Callable, Optional

from sqlalchemy import desc, select, text

from adapters.base import sanitize_payload, sanitize_untrusted_text
from db.models import (
    AgentDecisionRow,
    ApprovalRow,
    AuditEventRow,
    EpisodicMemoryRow,
    EvidenceReferenceRow,
    IncidentReportRow,
    IncidentRow,
    RemediationActionRow,
    RunbookRow,
    ToolExecutionRow,
)
from db.session import DatabaseManager
from memory import DEFAULT_RUNBOOKS, HistoricalIncidentRecord, RunbookEntry

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def compute_text_embedding(text_value: str, dim: int = 64) -> list[float]:
    """
    Deterministic normalized feature-hashing embedding vector (zero external API
    dependency; replaceable via `embed_fn` injection).
    """
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall((text_value or "").lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:2], "big") % dim
        sign = 1.0 if (digest[2] % 2 == 0) else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class IncidentRepository:
    """Transactional DB access for incidents, trajectories, approvals, reports, and analytics."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def create_incident(
        self,
        *,
        alert: dict[str, Any],
        thread_id: str,
        tenant_id: str = "default",
        status: str = "received",
        is_duplicate: bool = False,
        duplicate_of: Optional[str] = None,
        parent_incident_id: Optional[str] = None,
        correlation_group_id: Optional[str] = None,
        correlation_reason: Optional[str] = None,
    ) -> IncidentRow:
        sanitized_payload = sanitize_payload(alert.get("raw_payload") or {})
        row = IncidentRow(
            alert_id=str(alert["alert_id"]),
            thread_id=thread_id,
            tenant_id=tenant_id,
            service=str(alert["service"]),
            metric=str(alert["metric"]),
            value=float(alert["value"]),
            threshold=float(alert["threshold"]),
            severity=str(alert["severity"]),
            status=status,
            is_duplicate=is_duplicate,
            duplicate_of=duplicate_of,
            parent_incident_id=parent_incident_id,
            correlation_group_id=correlation_group_id,
            correlation_reason=correlation_reason,
            raw_payload_json=sanitized_payload,
        )
        with self.db.session_scope() as session:
            session.add(row)
            session.flush()
            session.refresh(row)
            return row

    def get_incident(self, incident_id: str, tenant_id: str = "default") -> Optional[IncidentRow]:
        with self.db.session_scope() as session:
            stmt = select(IncidentRow).where(
                IncidentRow.id == incident_id,
                IncidentRow.tenant_id == tenant_id,
            )
            return session.scalar(stmt)

    def get_incident_by_alert_or_id(self, identifier: str, tenant_id: str = "default") -> Optional[IncidentRow]:
        with self.db.session_scope() as session:
            stmt = (
                select(IncidentRow)
                .where(
                    IncidentRow.tenant_id == tenant_id,
                    (IncidentRow.id == identifier) | (IncidentRow.alert_id == identifier),
                )
                .order_by(desc(IncidentRow.created_at))
            )
            return session.scalar(stmt)

    def list_incidents(
        self,
        *,
        tenant_id: str = "default",
        status: Optional[str] = None,
        severity: Optional[str] = None,
        service: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[IncidentRow]:
        with self.db.session_scope() as session:
            stmt = select(IncidentRow).where(IncidentRow.tenant_id == tenant_id)
            if status:
                stmt = stmt.where(IncidentRow.status == status)
            if severity:
                stmt = stmt.where(IncidentRow.severity == severity)
            if service:
                stmt = stmt.where(IncidentRow.service == service)
            stmt = stmt.order_by(desc(IncidentRow.created_at)).offset(offset).limit(limit)
            return list(session.scalars(stmt).all())

    def sync_workflow_state(
        self,
        *,
        incident_id: str,
        state: dict[str, Any],
        tenant_id: str = "default",
    ) -> IncidentRow:
        """
        Persist an entire LangGraph `IncidentState` snapshot atomically into
        incidents, evidence_references, tool_executions, agent_decisions,
        approvals, remediation_actions, incident_reports, and audit_events.
        """
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == incident_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None:
                raise KeyError(f"Incident '{incident_id}' not found for tenant '{tenant_id}'.")

            row.status = str(state.get("status") or row.status)
            row.is_duplicate = bool(state.get("is_duplicate", row.is_duplicate))
            row.duplicate_of = state.get("duplicate_of")
            if state.get("parent_incident_id") is not None:
                row.parent_incident_id = state.get("parent_incident_id")
            if state.get("correlation_group_id") is not None:
                row.correlation_group_id = state.get("correlation_group_id")
            if state.get("correlation_reason") is not None:
                row.correlation_reason = state.get("correlation_reason")
            row.triage_json = state.get("triage_result")
            row.diagnosis_json = state.get("diagnosis")
            row.hypotheses_json = list(state.get("hypotheses") or [])
            row.remediation_plan_json = state.get("remediation_plan")
            row.reflection_json = state.get("reflection_result")
            row.chosen_action_json = state.get("chosen_action")
            row.policy_decision_json = state.get("policy_decision")
            row.pending_approval_json = state.get("pending_approval")
            row.execution_result_json = state.get("execution_result")
            row.verification_result_json = state.get("verification_result")
            row.escalation_reason = state.get("escalation_reason")
            row.retry_count = int(state.get("retry_count", 0))
            row.remediation_loops = int(state.get("remediation_loops", 0))

            report_data = state.get("incident_report_data") or {}
            if report_data.get("recovery_duration_ms") is not None:
                row.recovery_duration_ms = float(report_data["recovery_duration_ms"])
            if row.status == "resolved" and row.resolved_at is None:
                row.resolved_at = datetime.now(timezone.utc)

            # Replace-sync child trajectory tables inside the same transaction so
            # checkpoint resumes never duplicate historical rows.
            for child in list(row.evidence_refs):
                session.delete(child)
            for child in list(row.tool_executions):
                session.delete(child)
            for child in list(row.decisions):
                session.delete(child)
            for child in list(row.remediations):
                session.delete(child)
            session.flush()

            diagnosis = state.get("diagnosis") or {}
            for ref in diagnosis.get("evidence_refs") or []:
                session.add(
                    EvidenceReferenceRow(
                        incident_id=row.id,
                        source_agent="rca",
                        evidence_type="diagnosis_ref",
                        reference=sanitize_untrusted_text(str(ref), 1000),
                    )
                )
            for domain, finding in (state.get("investigation_findings") or {}).items():
                session.add(
                    EvidenceReferenceRow(
                        incident_id=row.id,
                        source_agent=f"{domain}_investigator",
                        evidence_type=domain,
                        reference=f"{domain}_finding",
                        payload_json=sanitize_payload(finding),
                    )
                )

            for tc in state.get("tool_calls") or []:
                tc_dict = tc if isinstance(tc, dict) else asdict(tc)
                res = tc_dict.get("result") or {}
                session.add(
                    ToolExecutionRow(
                        incident_id=row.id,
                        tool_name=str(tc_dict.get("tool_name", "")),
                        adapter=str(res.get("source") or "simulation"),
                        mode=str(res.get("mode") or "simulation"),
                        arguments_json=sanitize_payload(tc_dict.get("arguments") or {}),
                        result_json=sanitize_payload(res) if isinstance(res, dict) else {"value": str(res)},
                        success=bool(tc_dict.get("success", False)),
                        timed_out=bool(res.get("timed_out", False)) if isinstance(res, dict) else False,
                        uncertain_mutation=bool(res.get("uncertain_mutation", False)) if isinstance(res, dict) else False,
                        latency_ms=float(tc_dict.get("latency_ms", 0.0)),
                        error=sanitize_untrusted_text(tc_dict["error"], 500) if tc_dict.get("error") else None,
                    )
                )

            for dec in state.get("decisions") or []:
                dec_dict = dec if isinstance(dec, dict) else asdict(dec)
                session.add(
                    AgentDecisionRow(
                        incident_id=row.id,
                        agent=str(dec_dict.get("agent", "")),
                        reasoning=sanitize_untrusted_text(str(dec_dict.get("reasoning", "")), 2000),
                        decision=sanitize_untrusted_text(str(dec_dict.get("decision", "")), 1000),
                        confidence=dec_dict.get("confidence"),
                        validation_failed=bool(dec_dict.get("validation_failed", False)),
                    )
                )

            existing_approval_ids = {
                a.approval_id
                for a in session.scalars(select(ApprovalRow).where(ApprovalRow.incident_id == row.id)).all()
            }
            for app_rec in state.get("approval_history") or []:
                app_id = str(app_rec.get("approval_id", ""))
                if app_id and app_id not in existing_approval_ids:
                    session.add(
                        ApprovalRow(
                            approval_id=app_id,
                            incident_id=row.id,
                            thread_id=str(app_rec.get("thread_id", row.thread_id)),
                            service=str(app_rec.get("service", row.service)),
                            action=str(app_rec.get("action", "")),
                            arguments_json=app_rec.get("arguments") or {},
                            action_digest=str(app_rec.get("action_digest", "")),
                            approved=bool(app_rec.get("approved", False)),
                            approver=str(app_rec.get("approver", "")),
                            reason=sanitize_untrusted_text(str(app_rec.get("reason", "")), 1000),
                            consumed=True,
                        )
                    )

            chosen = state.get("chosen_action")
            if chosen:
                rem_status = (
                    "verified"
                    if row.status == "resolved"
                    else ("rejected" if state.get("approval_decision") == "rejected" else row.status)
                )
                session.add(
                    RemediationActionRow(
                        incident_id=row.id,
                        action_name=str(chosen.get("action", "unknown")),
                        arguments_json=chosen.get("arguments") or {},
                        status=rem_status,
                        result_json=sanitize_payload(state.get("execution_result")),
                        verification_json=sanitize_payload(state.get("verification_result")),
                        remediation_loop=row.remediation_loops,
                    )
                )

            if state.get("final_report"):
                existing_report = session.scalar(
                    select(IncidentReportRow).where(IncidentReportRow.incident_id == row.id)
                )
                if existing_report is None:
                    session.add(
                        IncidentReportRow(
                            incident_id=row.id,
                            summary_markdown=str(state["final_report"]),
                            report_data_json=sanitize_payload(report_data),
                            lessons_learned_json=list(report_data.get("lessons_learned") or []),
                            final_status=row.status,
                            recovery_duration_ms=row.recovery_duration_ms,
                        )
                    )
                else:
                    existing_report.summary_markdown = str(state["final_report"])
                    existing_report.report_data_json = sanitize_payload(report_data)
                    existing_report.lessons_learned_json = list(report_data.get("lessons_learned") or [])
                    existing_report.final_status = row.status
                    existing_report.recovery_duration_ms = row.recovery_duration_ms

            session.flush()
            session.refresh(row)
            return row

    def record_audit_event(
        self,
        *,
        tenant_id: str = "default",
        incident_id: Optional[str] = None,
        actor: str,
        role: str,
        event_type: str,
        detail: Optional[dict[str, Any]] = None,
    ) -> None:
        with self.db.session_scope() as session:
            session.add(
                AuditEventRow(
                    incident_id=incident_id,
                    tenant_id=tenant_id,
                    actor=actor,
                    role=role,
                    event_type=event_type,
                    detail_json=sanitize_payload(detail or {}),
                )
            )

    def get_incident_history(self, incident_id: str, tenant_id: str = "default") -> Optional[dict[str, Any]]:
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == incident_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None:
                return None
            return {
                "incident_id": row.id,
                "status": row.status,
                "decisions": [
                    {
                        "agent": d.agent,
                        "reasoning": d.reasoning,
                        "decision": d.decision,
                        "confidence": d.confidence,
                        "validation_failed": d.validation_failed,
                        "created_at": d.created_at.isoformat(),
                    }
                    for d in row.decisions
                ],
                "tool_executions": [
                    {
                        "tool_name": t.tool_name,
                        "adapter": t.adapter,
                        "mode": t.mode,
                        "arguments": t.arguments_json,
                        "result": t.result_json,
                        "success": t.success,
                        "timed_out": t.timed_out,
                        "uncertain_mutation": t.uncertain_mutation,
                        "latency_ms": t.latency_ms,
                        "error": t.error,
                        "created_at": t.created_at.isoformat(),
                    }
                    for t in row.tool_executions
                ],
                "evidence_references": [
                    {
                        "source_agent": e.source_agent,
                        "evidence_type": e.evidence_type,
                        "reference": e.reference,
                        "payload": e.payload_json,
                    }
                    for e in row.evidence_refs
                ],
                "approvals": [
                    {
                        "approval_id": a.approval_id,
                        "approved": a.approved,
                        "approver": a.approver,
                        "action": a.action,
                        "arguments": a.arguments_json,
                        "reason": a.reason,
                        "created_at": a.created_at.isoformat(),
                    }
                    for a in row.approvals
                ],
            }

    def get_remediations(self, incident_id: str, tenant_id: str = "default") -> Optional[list[dict[str, Any]]]:
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == incident_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None:
                return None
            return [
                {
                    "action_name": r.action_name,
                    "arguments": r.arguments_json,
                    "status": r.status,
                    "result": r.result_json,
                    "verification": r.verification_json,
                    "remediation_loop": r.remediation_loop,
                    "created_at": r.created_at.isoformat(),
                }
                for r in row.remediations
            ]

    def get_report(self, incident_id: str, tenant_id: str = "default") -> Optional[dict[str, Any]]:
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == incident_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None or row.report is None:
                return None
            rep = row.report
            return {
                "incident_id": row.id,
                "alert_id": row.alert_id,
                "service": row.service,
                "final_status": rep.final_status,
                "recovery_duration_ms": rep.recovery_duration_ms,
                "summary_markdown": rep.summary_markdown,
                "report_data": rep.report_data_json,
                "lessons_learned": rep.lessons_learned_json,
                "created_at": rep.created_at.isoformat(),
            }

    def get_analytics(self, tenant_id: str = "default") -> dict[str, Any]:
        with self.db.session_scope() as session:
            rows = list(
                session.scalars(
                    select(IncidentRow)
                    .where(IncidentRow.tenant_id == tenant_id)
                    .order_by(desc(IncidentRow.created_at))
                ).all()
            )
        total = len(rows)
        active_statuses = {"received", "ingesting", "triaging", "investigating", "diagnosing", "reinvestigating", "planning", "reflecting", "policy_checking", "awaiting_approval", "executing", "verifying"}
        active = sum(1 for r in rows if r.status in active_statuses)
        critical = sum(1 for r in rows if r.severity == "critical")
        resolved = sum(1 for r in rows if r.status == "resolved")
        escalated = sum(1 for r in rows if r.status == "escalated")
        awaiting_approval = sum(1 for r in rows if r.status == "awaiting_approval")

        durations = [r.recovery_duration_ms for r in rows if r.status == "resolved" and r.recovery_duration_ms is not None]
        mttr_ms = round(sum(durations) / len(durations), 2) if durations else None

        severity_dist: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for r in rows:
            severity_dist[r.severity] = severity_dist.get(r.severity, 0) + 1

        recent = [
            {
                "id": r.id,
                "alert_id": r.alert_id,
                "service": r.service,
                "severity": r.severity,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows[:10]
        ]

        return {
            "total_incidents": total,
            "active_incidents": active,
            "critical_incidents": critical,
            "resolved_incidents": resolved,
            "escalated_incidents": escalated,
            "awaiting_approval": awaiting_approval,
            "mean_time_to_resolution_ms": mttr_ms,
            "severity_distribution": severity_dist,
            "recent_activity": recent,
        }

    def find_correlated_root_incident(
        self,
        *,
        tenant_id: str,
        downstream_services: list[str],
        window_minutes: int = 15,
        exclude_incident_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Optional[IncidentRow]:
        """
        Find a recent downstream incident within `window_minutes` that explains
        a cascading failure in an upstream caller service.
        """
        if not downstream_services:
            return None
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(minutes=window_minutes)
        with self.db.session_scope() as session:
            stmt = (
                select(IncidentRow)
                .where(
                    IncidentRow.tenant_id == tenant_id,
                    IncidentRow.service.in_(downstream_services),
                    IncidentRow.is_duplicate.is_(False),
                    IncidentRow.status != "duplicate",
                    IncidentRow.created_at >= cutoff,
                )
                .order_by(desc(IncidentRow.created_at))
            )
            candidates = list(session.scalars(stmt).all())

        # Prefer deepest leaf dependency that is root (no parent_incident_id) or has active faults / awaiting_approval.
        svc_priority = {svc: idx for idx, svc in enumerate(reversed(downstream_services))}

        def _rank(row: IncidentRow) -> tuple[int, int, int]:
            is_root = 1 if row.parent_incident_id is None else 0
            diag = row.diagnosis_json or {}
            has_fault = 1 if (diag.get("category") == "injected_fault" or any(str(r).startswith("fault:") for r in (diag.get("evidence_refs") or []))) else 0
            active = 1 if row.status in ("awaiting_approval", "executing", "investigating", "resolved") else 0
            return (is_root, has_fault, active, svc_priority.get(row.service, -1))

        filtered = [r for r in candidates if r.id != exclude_incident_id]
        if not filtered:
            return None
        # Choose highest-ranked root candidate (preferring root causes and deepest downstream services).
        best = max(filtered, key=_rank)
        # Follow parent pointer one hop if needed.
        if best.parent_incident_id:
            parent = self.get_incident(best.parent_incident_id, tenant_id=tenant_id)
            if parent is not None and parent.id != exclude_incident_id:
                return parent
        return best

    def list_correlated_children(
        self,
        *,
        parent_incident_id: str,
        tenant_id: str = "default",
        status_filter: Optional[str] = "correlated",
    ) -> list[IncidentRow]:
        with self.db.session_scope() as session:
            stmt = select(IncidentRow).where(
                IncidentRow.tenant_id == tenant_id,
                IncidentRow.parent_incident_id == parent_incident_id,
            )
            if status_filter:
                stmt = stmt.where(IncidentRow.status == status_filter)
            stmt = stmt.order_by(IncidentRow.created_at)
            return list(session.scalars(stmt).all())

    def link_correlated_incident(
        self,
        *,
        child_id: str,
        parent_incident_id: str,
        correlation_group_id: str,
        reason: str,
        new_status: Optional[str] = None,
        tenant_id: str = "default",
    ) -> Optional[IncidentRow]:
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == child_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None:
                return None
            row.parent_incident_id = parent_incident_id
            row.correlation_group_id = correlation_group_id
            row.correlation_reason = sanitize_untrusted_text(reason, 1000)
            if new_status:
                row.status = new_status
                if new_status == "correlated":
                    row.pending_approval_json = None
            session.flush()
            session.refresh(row)
            return row

    def record_independent_verification(
        self,
        *,
        incident_id: str,
        tenant_id: str = "default",
        verification_result: dict[str, Any],
        resolved: bool,
        decision_reasoning: str,
        decision_label: str,
        tool_latency_ms: float = 0.0,
        note: Optional[str] = None,
    ) -> Optional[IncidentRow]:
        with self.db.session_scope() as session:
            row = session.scalar(
                select(IncidentRow).where(
                    IncidentRow.id == incident_id,
                    IncidentRow.tenant_id == tenant_id,
                )
            )
            if row is None:
                return None
            row.verification_result_json = sanitize_payload(verification_result)
            if resolved:
                row.status = "resolved"
                row.resolved_at = datetime.now(timezone.utc)
                row.recovery_duration_ms = max(
                    0.0,
                    (row.resolved_at - row.created_at.replace(tzinfo=row.created_at.tzinfo or timezone.utc)).total_seconds()
                    * 1000.0,
                )
                row.escalation_reason = None
            else:
                row.escalation_reason = sanitize_untrusted_text(note or decision_reasoning, 1000)

            session.add(
                ToolExecutionRow(
                    incident_id=row.id,
                    tool_name="verify_slo",
                    adapter=str(verification_result.get("source") or "prometheus"),
                    mode=str(verification_result.get("mode") or "integration"),
                    arguments_json={
                        "service": row.service,
                        "metric": row.metric,
                        "threshold": row.threshold,
                    },
                    result_json=sanitize_payload(verification_result),
                    success=bool(resolved or verification_result.get("value") is not None),
                    latency_ms=float(tool_latency_ms),
                    error=None if resolved else sanitize_untrusted_text(decision_reasoning, 500),
                )
            )
            session.add(
                AgentDecisionRow(
                    incident_id=row.id,
                    agent="verification",
                    reasoning=sanitize_untrusted_text(decision_reasoning, 2000),
                    decision=sanitize_untrusted_text(decision_label, 1000),
                    confidence=None,
                    validation_failed=False,
                )
            )
            if resolved:
                summary_md = (
                    f"# Incident Report — {row.alert_id}\n\n"
                    f"**Service:** {row.service} (cascading correlated incident)\n"
                    f"**Root Incident:** {row.parent_incident_id}\n"
                    f"**Correlation Reason:** {row.correlation_reason}\n"
                    f"**Triggering Metric:** {row.metric} = {row.value} (SLO threshold {row.threshold})\n"
                    f"**Independent Post-Recovery Verification:** {verification_result.get('metric')} = {verification_result.get('value')} "
                    f"(source={verification_result.get('source')}, within_slo={verification_result.get('within_slo')})\n"
                    f"**Final Status:** resolved (verified independently without duplicate remediation)\n"
                )
                rep_data = {
                    "alert": {
                        "alert_id": row.alert_id,
                        "service": row.service,
                        "metric": row.metric,
                        "value": row.value,
                        "threshold": row.threshold,
                        "severity": row.severity,
                    },
                    "parent_incident_id": row.parent_incident_id,
                    "correlation_group_id": row.correlation_group_id,
                    "correlation_reason": row.correlation_reason,
                    "verification_result": sanitize_payload(verification_result),
                    "recovery_duration_ms": row.recovery_duration_ms,
                    "final_status": "resolved",
                    "lessons_learned": [
                        "Correlated cascading upstream alert avoided duplicate remediation.",
                        "Secondary incident closed only after independent SLO verification passed.",
                    ],
                }
                existing_rep = session.scalar(
                    select(IncidentReportRow).where(IncidentReportRow.incident_id == row.id)
                )
                if existing_rep is None:
                    session.add(
                        IncidentReportRow(
                            incident_id=row.id,
                            summary_markdown=summary_md,
                            report_data_json=rep_data,
                            lessons_learned_json=rep_data["lessons_learned"],
                            final_status="resolved",
                            recovery_duration_ms=row.recovery_duration_ms,
                        )
                    )
                else:
                    existing_rep.summary_markdown = summary_md
                    existing_rep.report_data_json = rep_data
                    existing_rep.lessons_learned_json = rep_data["lessons_learned"]
                    existing_rep.final_status = "resolved"
                    existing_rep.recovery_duration_ms = row.recovery_duration_ms

            session.flush()
            session.refresh(row)
            return row


class PersistentMemoryStore:
    """
    Database-backed episodic memory + runbook store implementing the
    `IncidentMemoryStore` contract with vector similarity search (pgvector on
    PostgreSQL, cosine similarity on SQLite), staleness guard, and prompt-
    injection sanitization.
    """

    def __init__(
        self,
        db: DatabaseManager,
        *,
        tenant_id: str = "default",
        seed_runbooks: bool = True,
        embed_fn: Optional[Callable[[str], list[float]]] = None,
    ) -> None:
        self.db = db
        self.tenant_id = tenant_id
        self.embed_fn = embed_fn or compute_text_embedding
        if seed_runbooks:
            self._seed_default_runbooks()

    def _seed_default_runbooks(self) -> None:
        with self.db.session_scope() as session:
            existing = set(session.scalars(select(RunbookRow.runbook_id)).all())
            for rb in DEFAULT_RUNBOOKS:
                if rb.runbook_id not in existing:
                    emb = self.embed_fn(f"{rb.service} {rb.title} {' '.join(rb.symptoms)}")
                    session.add(
                        RunbookRow(
                            runbook_id=rb.runbook_id,
                            service=rb.service,
                            title=rb.title,
                            symptoms_json=list(rb.symptoms),
                            recommended_steps_json=list(rb.recommended_steps),
                            contraindications_json=list(rb.contraindications),
                            embedding_json=emb,
                        )
                    )

    def register_alert_or_detect_duplicate(
        self,
        *,
        incident_id: str,
        service: str,
        metric: str,
        window_minutes: int = 15,
        now: Optional[datetime] = None,
    ) -> tuple[bool, Optional[str]]:
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(minutes=window_minutes)
        with self.db.session_scope() as session:
            stmt = (
                select(IncidentRow)
                .where(
                    IncidentRow.tenant_id == self.tenant_id,
                    IncidentRow.service == service,
                    IncidentRow.metric == metric,
                    IncidentRow.is_duplicate.is_(False),
                    IncidentRow.alert_id != incident_id,
                    IncidentRow.status.notin_(["resolved", "duplicate"]),
                    IncidentRow.created_at >= cutoff,
                )
                .order_by(desc(IncidentRow.created_at))
            )
            match = session.scalar(stmt)
            if match is not None:
                return True, match.alert_id
            return False, None

    def record_incident(self, record: HistoricalIncidentRecord) -> None:
        emb = self.embed_fn(f"{record.service} {record.metric} {record.root_cause} {record.lessons_learned}")
        try:
            created_dt = datetime.fromisoformat(record.created_at)
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=timezone.utc)
        except Exception:
            created_dt = datetime.now(timezone.utc)

        with self.db.session_scope() as session:
            row = EpisodicMemoryRow(
                incident_id=record.incident_id,
                tenant_id=self.tenant_id,
                service=record.service,
                metric=record.metric,
                root_cause=sanitize_untrusted_text(record.root_cause, 1000),
                category=record.category,
                actions_taken_json=[sanitize_untrusted_text(a, 200) for a in record.actions_taken],
                outcome=record.outcome,
                lessons_learned=sanitize_untrusted_text(record.lessons_learned, 1000),
                embedding_json=emb,
                created_at=created_dt,
            )
            session.add(row)
            session.flush()
            if self.db.is_postgres:
                vec_str = "[" + ",".join(str(x) for x in emb) + "]"
                session.execute(
                    text("UPDATE episodic_memories SET embedding = CAST(:vec AS vector) WHERE id = :id"),
                    {"vec": vec_str, "id": row.id},
                )

    def add_runbook(self, entry: RunbookEntry) -> None:
        emb = self.embed_fn(f"{entry.service} {entry.title} {' '.join(entry.symptoms)}")
        with self.db.session_scope() as session:
            session.add(
                RunbookRow(
                    runbook_id=entry.runbook_id,
                    service=entry.service,
                    title=sanitize_untrusted_text(entry.title, 250),
                    symptoms_json=[sanitize_untrusted_text(s, 200) for s in entry.symptoms],
                    recommended_steps_json=[sanitize_untrusted_text(s, 200) for s in entry.recommended_steps],
                    contraindications_json=[sanitize_untrusted_text(s, 200) for s in entry.contraindications],
                    embedding_json=emb,
                )
            )

    def search_similar_incidents(
        self,
        *,
        service: str,
        metric: Optional[str] = None,
        max_age_days: int = 90,
        limit: int = 5,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(days=max_age_days)
        query_emb = self.embed_fn(f"{service} {metric or ''}")

        with self.db.session_scope() as session:
            all_rows = list(
                session.scalars(
                    select(EpisodicMemoryRow).where(
                        EpisodicMemoryRow.tenant_id == self.tenant_id,
                        EpisodicMemoryRow.service == service,
                    )
                ).all()
            )

        stale_filtered = 0
        scored: list[tuple[float, dict[str, Any]]] = []
        for rec in all_rows:
            created = rec.created_at
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created < cutoff:
                stale_filtered += 1
                continue
            sim = cosine_similarity(query_emb, rec.embedding_json or [])
            if metric and rec.metric == metric:
                sim += 0.25
            scored.append(
                (
                    sim,
                    {
                        "incident_id": rec.incident_id,
                        "service": sanitize_untrusted_text(rec.service, 120),
                        "metric": sanitize_untrusted_text(rec.metric, 120),
                        "root_cause": sanitize_untrusted_text(rec.root_cause, 400),
                        "category": rec.category,
                        "actions_taken": [sanitize_untrusted_text(a, 160) for a in (rec.actions_taken_json or [])[:5]],
                        "outcome": rec.outcome,
                        "lessons_learned": sanitize_untrusted_text(rec.lessons_learned, 300),
                        "similarity": round(sim, 4),
                        "created_at": created.isoformat(),
                    },
                )
            )

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return {
            "service": service,
            "matches": [item for _, item in scored[:limit]],
            "stale_filtered_count": stale_filtered,
        }

    def search_runbooks(
        self,
        *,
        service: str,
        keywords: Optional[list[str]] = None,
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        query_emb = self.embed_fn(f"{service} {' '.join(keywords or [])}")
        with self.db.session_scope() as session:
            rows = list(session.scalars(select(RunbookRow)).all())

        scored: list[tuple[float, dict[str, Any]]] = []
        for rb in rows:
            sim = cosine_similarity(query_emb, rb.embedding_json or [])
            if rb.service == service:
                sim += 0.5
            if sim > 0.15:
                scored.append(
                    (
                        sim,
                        {
                            "runbook_id": rb.runbook_id,
                            "title": sanitize_untrusted_text(rb.title, 200),
                            "recommended_steps": [sanitize_untrusted_text(s, 200) for s in (rb.recommended_steps_json or [])],
                            "contraindications": [sanitize_untrusted_text(c, 200) for c in (rb.contraindications_json or [])],
                            "similarity": round(sim, 4),
                        },
                    )
                )
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in scored[:limit]]
