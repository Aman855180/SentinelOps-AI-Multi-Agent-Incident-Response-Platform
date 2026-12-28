"""
schemas.py
----------
Pydantic v2 schemas for boundary validation and structured LLM outputs.

Every LLM output entering the LangGraph workflow (Monitor, Diagnosis,
Decision) is validated against these schemas so malformed JSON, out-of-range
confidences, or hallucinated/unsafe tool arguments are caught before any
execution node runs.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

SeverityLevel = Literal["low", "medium", "high", "critical"]
ActionName = Literal[
    "restart_service",
    "scale_service",
    "rollback_deployment",
    "disable_fault",
    "restore_service_state",
    "page_oncall",
]

ALLOWED_ACTIONS: tuple[str, ...] = (
    "restart_service",
    "scale_service",
    "rollback_deployment",
    "disable_fault",
    "restore_service_state",
    "page_oncall",
)

SUPPORTED_DEMO_FAULTS: tuple[str, ...] = (
    "high_latency",
    "error_500",
    "unavailable",
    "db_degradation",
    "slow_response",
    "load_spike",
)

MIN_SCALE_REPLICAS = 1
MAX_SCALE_REPLICAS = 20


class TelemetryAlertModel(BaseModel):
    """Validated inbound alert payload at the system boundary."""

    alert_id: str = Field(min_length=1)
    service: str = Field(min_length=1)
    metric: str = Field(min_length=1)
    value: float
    threshold: float
    severity: SeverityLevel
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class MonitorOutput(BaseModel):
    """Structured output contract for the Monitor / Triage node."""

    is_genuine: bool = True
    severity: SeverityLevel
    reasoning: str = Field(min_length=1)
    decision: str = Field(min_length=1)
    impact_summary: str = ""
    urgency: Literal["immediate", "high", "normal", "low"] = "normal"
    immediate_escalation: bool = False
    investigation_plan: list[str] = Field(default_factory=list)


class Hypothesis(BaseModel):
    """Single ranked root-cause hypothesis with supporting and contradictory evidence."""

    hypothesis: str = Field(min_length=1)
    category: str = "unknown"
    confidence: float = Field(ge=0.0, le=1.0)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)


class DiagnosisOutput(BaseModel):
    """Structured output contract for the Diagnosis / RCA node."""

    hypothesis: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    category: Optional[str] = None
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    needs_more_evidence: bool = False
    requested_investigators: list[str] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    """Structured remediation plan with blast radius, alternatives, and verification criteria."""

    action: ActionName
    arguments: dict[str, Any]
    reasoning: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    expected_outcome: str = ""
    risk_level: SeverityLevel = "medium"
    blast_radius: str = "single-service"
    is_destructive: bool = False
    alternatives: list[str] = Field(default_factory=list)
    verification_criteria: dict[str, Any] = Field(default_factory=dict)


class ReflectionOutput(BaseModel):
    """Reflection/critic review of RCA + RemediationPlan prior to Policy Gate."""

    approved: bool = True
    critique: str = Field(min_length=1)
    unsupported_assumptions: list[str] = Field(default_factory=list)
    recommended_adjustments: Optional[str] = None
    should_escalate: bool = False


class DecisionOutput(BaseModel):
    """Structured output contract for the Decision / Remediation Planner node."""

    action: ActionName
    arguments: dict[str, Any]
    reasoning: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("arguments")
    @classmethod
    def _arguments_must_be_dict(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            raise ValueError("arguments must be a JSON object")
        return v

    @model_validator(mode="after")
    def _validate_action_arguments(self) -> "DecisionOutput":
        args = self.arguments
        service = args.get("service")
        if not isinstance(service, str) or not service.strip():
            raise ValueError(f"Action '{self.action}' requires a non-empty string 'service' argument")

        if self.action == "restart_service":
            extra = set(args.keys()) - {"service"}
            if extra:
                raise ValueError(f"restart_service received unexpected arguments: {sorted(extra)}")

        elif self.action == "scale_service":
            extra = set(args.keys()) - {"service", "replicas"}
            if extra:
                raise ValueError(f"scale_service received unexpected arguments: {sorted(extra)}")
            replicas = args.get("replicas")
            if isinstance(replicas, bool) or not isinstance(replicas, int):
                raise ValueError("scale_service requires integer 'replicas'")
            if not (MIN_SCALE_REPLICAS <= replicas <= MAX_SCALE_REPLICAS):
                raise ValueError(
                    f"scale_service 'replicas' must be between {MIN_SCALE_REPLICAS} and {MAX_SCALE_REPLICAS}, got {replicas}"
                )

        elif self.action == "rollback_deployment":
            extra = set(args.keys()) - {"service", "to_version"}
            if extra:
                raise ValueError(f"rollback_deployment received unexpected arguments: {sorted(extra)}")
            to_version = args.get("to_version")
            if to_version is not None and (not isinstance(to_version, str) or not to_version.strip()):
                raise ValueError("rollback_deployment 'to_version' must be a non-empty string or null")

        elif self.action == "disable_fault":
            extra = set(args.keys()) - {"service", "fault_type"}
            if extra:
                raise ValueError(f"disable_fault received unexpected arguments: {sorted(extra)}")
            fault_type = args.get("fault_type")
            if fault_type is not None:
                if not isinstance(fault_type, str) or fault_type not in SUPPORTED_DEMO_FAULTS:
                    raise ValueError(
                        f"disable_fault 'fault_type' must be one of {SUPPORTED_DEMO_FAULTS}, got {fault_type!r}"
                    )

        elif self.action == "restore_service_state":
            extra = set(args.keys()) - {"service"}
            if extra:
                raise ValueError(f"restore_service_state received unexpected arguments: {sorted(extra)}")

        elif self.action == "page_oncall":
            extra = set(args.keys()) - {"service", "severity", "summary"}
            if extra:
                raise ValueError(f"page_oncall received unexpected arguments: {sorted(extra)}")
            for req in ("severity", "summary"):
                val = args.get(req)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"page_oncall requires a non-empty string '{req}' argument")

        return self


_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)


def parse_json_payload(raw_text: str) -> Any:
    """Parse JSON from an LLM response, stripping optional markdown code fences."""
    cleaned = (raw_text or "").strip()
    match = _CODE_FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()
    return json.loads(cleaned)


def validate_model_json(raw_text: str, schema: type[BaseModel]) -> BaseModel:
    """Parse raw text as JSON and validate against the given Pydantic schema."""
    payload = parse_json_payload(raw_text)
    return schema.model_validate(payload)
