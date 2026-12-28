"""
db/models.py
------------
SQLAlchemy 2.0 ORM schema covering all required incident lifecycle tables:
- incidents
- evidence_references
- tool_executions
- agent_decisions
- approvals
- remediation_actions
- incident_reports
- episodic_memories (with vector embedding support)
- runbooks
- audit_events
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class IncidentRow(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    alert_id: Mapped[str] = mapped_column(String(128), index=True)
    thread_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    metric: Mapped[str] = mapped_column(String(128))
    value: Mapped[float] = mapped_column(Float)
    threshold: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(32), index=True)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False)
    duplicate_of: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    parent_incident_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    correlation_group_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    correlation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    raw_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    triage_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    diagnosis_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    hypotheses_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    remediation_plan_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    reflection_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    chosen_action_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    policy_decision_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    pending_approval_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    execution_result_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    verification_result_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    escalation_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    remediation_loops: Mapped[int] = mapped_column(Integer, default=0)
    recovery_duration_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    evidence_refs: Mapped[list["EvidenceReferenceRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    tool_executions: Mapped[list["ToolExecutionRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    decisions: Mapped[list["AgentDecisionRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    approvals: Mapped[list["ApprovalRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    remediations: Mapped[list["RemediationActionRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    report: Mapped[Optional["IncidentReportRow"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", uselist=False
    )

    __table_args__ = (
        Index("ix_incidents_tenant_alert", "tenant_id", "alert_id"),
        Index("ix_incidents_tenant_service_metric", "tenant_id", "service", "metric"),
    )


class EvidenceReferenceRow(Base):
    __tablename__ = "evidence_references"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    source_agent: Mapped[str] = mapped_column(String(64))
    evidence_type: Mapped[str] = mapped_column(String(64))
    reference: Mapped[str] = mapped_column(Text)
    payload_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="evidence_refs")


class ToolExecutionRow(Base):
    __tablename__ = "tool_executions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    tool_name: Mapped[str] = mapped_column(String(64), index=True)
    adapter: Mapped[str] = mapped_column(String(64), default="simulation")
    mode: Mapped[str] = mapped_column(String(32), default="simulation")
    arguments_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    timed_out: Mapped[bool] = mapped_column(Boolean, default=False)
    uncertain_mutation: Mapped[bool] = mapped_column(Boolean, default=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="tool_executions")


class AgentDecisionRow(Base):
    __tablename__ = "agent_decisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    agent: Mapped[str] = mapped_column(String(64), index=True)
    reasoning: Mapped[str] = mapped_column(Text)
    decision: Mapped[str] = mapped_column(Text)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    validation_failed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="decisions")


class ApprovalRow(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    approval_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    thread_id: Mapped[str] = mapped_column(String(128), index=True)
    service: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(64))
    arguments_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    action_digest: Mapped[str] = mapped_column(String(128))
    approved: Mapped[bool] = mapped_column(Boolean)
    approver: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(Text, default="")
    consumed: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="approvals")


class RemediationActionRow(Base):
    __tablename__ = "remediation_actions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    action_name: Mapped[str] = mapped_column(String(64))
    arguments_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32))
    result_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    verification_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    remediation_loop: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="remediations")


class IncidentReportRow(Base):
    __tablename__ = "incident_reports"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), unique=True, index=True)
    summary_markdown: Mapped[str] = mapped_column(Text)
    report_data_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    lessons_learned_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    final_status: Mapped[str] = mapped_column(String(32))
    recovery_duration_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    incident: Mapped["IncidentRow"] = relationship(back_populates="report")


class EpisodicMemoryRow(Base):
    __tablename__ = "episodic_memories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(String(128), index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    metric: Mapped[str] = mapped_column(String(128))
    root_cause: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(64), default="unknown")
    actions_taken_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    outcome: Mapped[str] = mapped_column(String(32))
    lessons_learned: Mapped[str] = mapped_column(Text, default="")
    embedding_json: Mapped[list[float]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class RunbookRow(Base):
    __tablename__ = "runbooks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    runbook_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    title: Mapped[str] = mapped_column(String(256))
    symptoms_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    recommended_steps_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    contraindications_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    embedding_json: Mapped[list[float]] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AuditEventRow(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    incident_id: Mapped[Optional[str]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    actor: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    detail_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
