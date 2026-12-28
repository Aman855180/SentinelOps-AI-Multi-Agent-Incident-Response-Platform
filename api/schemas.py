"""
api/schemas.py
--------------
Typed Pydantic request and response contracts for the FastAPI server.
"""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field

from schemas import TelemetryAlertModel


class CreateIncidentRequest(BaseModel):
    alert: TelemetryAlertModel
    auto_run: bool = False


class ApprovalActionRequest(BaseModel):
    reason: str = Field(default="", max_length=1000)


class IncidentSummaryResponse(BaseModel):
    id: str
    alert_id: str
    thread_id: str
    tenant_id: str
    service: str
    metric: str
    value: float
    threshold: float
    severity: str
    status: str
    is_duplicate: bool
    duplicate_of: Optional[str] = None
    parent_incident_id: Optional[str] = None
    correlation_group_id: Optional[str] = None
    correlation_reason: Optional[str] = None
    retry_count: int
    remediation_loops: int
    recovery_duration_ms: Optional[float] = None
    created_at: str
    updated_at: str


class IncidentDetailResponse(IncidentSummaryResponse):
    triage: Optional[dict[str, Any]] = None
    diagnosis: Optional[dict[str, Any]] = None
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    remediation_plan: Optional[dict[str, Any]] = None
    reflection: Optional[dict[str, Any]] = None
    chosen_action: Optional[dict[str, Any]] = None
    policy_decision: Optional[dict[str, Any]] = None
    pending_approval: Optional[dict[str, Any]] = None
    execution_result: Optional[dict[str, Any]] = None
    verification_result: Optional[dict[str, Any]] = None
    escalation_reason: Optional[str] = None


class WorkflowStatusResponse(BaseModel):
    incident_id: str
    thread_id: str
    status: str
    remediation_loops: int
    retry_count: int
    pending_approval: Optional[dict[str, Any]] = None
    escalation_reason: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    database: dict[str, Any]
    adapter_mode: str
    checkpointer_type: str
    llm: dict[str, Any] = Field(default_factory=dict)


class AlertmanagerAlertItem(BaseModel):
    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: Optional[str] = None
    endsAt: Optional[str] = None
    fingerprint: Optional[str] = None


class AlertmanagerWebhookPayload(BaseModel):
    receiver: str = "incident-response-agent"
    status: str = "firing"
    alerts: list[AlertmanagerAlertItem] = Field(default_factory=list)
    groupLabels: dict[str, str] = Field(default_factory=dict)
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)
    externalURL: Optional[str] = None
    auto_run: bool = True


class DemoFaultToggleRequest(BaseModel):
    service: str = Field(min_length=1)
    fault_type: Optional[str] = None
    delay_ms: int = Field(default=1200, ge=0, le=10000)
    error_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    reason: str = Field(default="controlled SRE experiment", max_length=256)


class DemoTrafficBurstRequest(BaseModel):
    requests: int = Field(default=10, ge=1, le=60)
    write_ratio: float = Field(default=0.6, ge=0.0, le=1.0)
