"""
state.py
--------
Typed state definitions shared across the LangGraph workflow.

Design notes (see decision_log.md for the full rationale):
- We use a single `TypedDict` as the graph state because LangGraph's
  `StateGraph` merges partial dict updates from each node automatically,
  which is the framework's native mental model. A dataclass would require
  a custom reducer for every field; TypedDict + `Annotated` reducers is
  the idiomatic LangGraph pattern as of the 0.2.x API.
- Every field that should ACCUMULATE across nodes (logs, tool calls,
  memory) uses `operator.add` as its reducer so nodes can return only the
  new items instead of the full accumulated list.
- Every field that should be OVERWRITTEN (current status, diagnosis)
  has no reducer, so the latest node's value wins.
"""

from __future__ import annotations

import operator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal, Optional, TypedDict


class IncidentSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, Enum):
    RECEIVED = "received"
    INGESTING = "ingesting"
    TRIAGING = "triaging"
    MONITORING = "monitoring"
    INVESTIGATING = "investigating"
    DIAGNOSING = "diagnosing"
    REINVESTIGATING = "reinvestigating"
    PLANNING = "planning"
    REFLECTING = "reflecting"
    DECIDING = "deciding"
    POLICY_CHECKING = "policy_checking"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    RESOLVED = "resolved"
    ESCALATED = "escalated"
    FAILED = "failed"
    DUPLICATE = "duplicate"
    CORRELATED = "correlated"


def _merge_dicts(left: Optional[dict[str, Any]], right: Optional[dict[str, Any]]) -> dict[str, Any]:
    """Reducer that merges partial dicts emitted concurrently by parallel investigators."""
    merged = dict(left or {})
    if right:
        merged.update(right)
    return merged


@dataclass
class ToolCall:
    """A single tool invocation, kept for trajectory-based evaluation."""

    tool_name: str
    arguments: dict
    result: Any
    success: bool
    latency_ms: float
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    error: Optional[str] = None


@dataclass
class AgentDecision:
    """A single reasoning/decision checkpoint, kept for trajectory eval."""

    agent: str
    reasoning: str
    decision: str
    confidence: Optional[float] = None
    validation_failed: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class TelemetryAlert(TypedDict):
    alert_id: str
    service: str
    metric: str
    value: float
    threshold: float
    severity: str
    raw_payload: dict


class IncidentState(TypedDict):
    """
    The full graph state. Every agent node reads a subset of this and
    returns a partial dict; LangGraph merges it using the reducers below.
    """

    # --- Immutable input ---
    alert: TelemetryAlert

    # --- Mutable "latest value wins" fields (no reducer -> overwrite) ---
    status: str  # IncidentStatus value
    thread_id: Optional[str]  # LangGraph workflow thread binding
    started_at: Optional[str]  # Ingestion UTC timestamp
    ingested_alert: Optional[dict]  # Normalized alert metadata & incident_id
    is_duplicate: bool
    duplicate_of: Optional[str]
    parent_incident_id: Optional[str]
    correlation_group_id: Optional[str]
    correlation_reason: Optional[str]
    triage_result: Optional[dict]
    investigation_plan: list[str]
    investigation_rounds: int
    diagnosis: Optional[dict]  # structured root-cause hypothesis + ranked hypotheses
    hypotheses: list[dict]  # ranked candidate hypotheses
    remediation_plan: Optional[dict]  # structured RemediationPlan
    reflection_result: Optional[dict]  # reflection/critic output
    chosen_action: Optional[dict]  # the action Decision/Planner selected
    policy_decision: Optional[dict]  # deterministic Policy & Safety Gate verdict
    pending_approval: Optional[dict]  # bound approval ticket waiting for human decision
    approval_decision: Optional[str]  # "approved" | "rejected" | None
    execution_result: Optional[dict]
    verification_result: Optional[dict]
    incident_report_data: Optional[dict]  # structured post-incident report data
    final_report: Optional[str]
    llm_usage: Optional[dict]
    retry_count: int
    remediation_loops: int
    escalation_reason: Optional[str]

    # --- Accumulating / concurrent-safe fields (with reducers) ---
    investigation_findings: Annotated[dict[str, Any], _merge_dicts]  # parallel investigator outputs
    tool_calls: Annotated[list[ToolCall], operator.add]
    decisions: Annotated[list[AgentDecision], operator.add]
    messages: Annotated[list[dict], operator.add]  # LLM chat trajectory
    memory: Annotated[list[str], operator.add]  # cross-run episodic notes
    failed_actions: Annotated[list[dict], operator.add]  # actions that failed exec or verification
    approval_history: Annotated[list[dict], operator.add]  # human approval/rejection records
    consumed_approval_ids: Annotated[list[str], operator.add]  # single-use approval anti-replay set
    audit_log: Annotated[list[dict], operator.add]  # policy & tool audit records


def new_incident_state(alert: TelemetryAlert, thread_id: Optional[str] = None) -> IncidentState:
    """Factory for a fresh state given an incoming alert."""
    return IncidentState(
        alert=alert,
        status=IncidentStatus.RECEIVED.value,
        thread_id=thread_id,
        started_at=datetime.now(timezone.utc).isoformat(),
        ingested_alert=None,
        is_duplicate=False,
        duplicate_of=None,
        parent_incident_id=None,
        correlation_group_id=None,
        correlation_reason=None,
        triage_result=None,
        investigation_plan=[],
        investigation_rounds=0,
        diagnosis=None,
        hypotheses=[],
        remediation_plan=None,
        reflection_result=None,
        chosen_action=None,
        policy_decision=None,
        pending_approval=None,
        approval_decision=None,
        execution_result=None,
        verification_result=None,
        incident_report_data=None,
        final_report=None,
        llm_usage=None,
        retry_count=0,
        remediation_loops=0,
        escalation_reason=None,
        investigation_findings={},
        tool_calls=[],
        decisions=[],
        messages=[],
        memory=[],
        failed_actions=[],
        approval_history=[],
        consumed_approval_ids=[],
        audit_log=[],
    )
