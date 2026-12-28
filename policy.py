"""
policy.py
---------
Deterministic Policy & Safety Gate (Agent 6).

The LLM is NEVER the sole authority deciding whether a potentially dangerous
action is permitted. All proposed actions pass through deterministic rules:
1. Agent-role RBAC tool permissions (`AGENT_TOOL_PERMISSIONS`).
2. Typed schema & argument bounds validation (`DecisionOutput`).
3. Service allowlists & protected control-plane blocklists.
4. Resource limits (`max_replicas`, allowed namespaces).
5. Evidence-consistency rules (e.g. `rollback_deployment` requires deploy evidence).
6. Cryptographically/structurally bound single-use Human Approval gate:
   - Bound to `incident_id`, `thread_id`, `service`, `action`, `arguments`,
     `remediation_loop`, `approval_id`, `action_digest`, and `expires_at`.
   - Enforces authorized human approver identity (disallows non-human/system IDs).
   - Consumed after single use so approvals cannot be replayed across loops,
     actions, services, incidents, or users.
   - Rejected approvals deterministically deny execution and escalate.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any, Literal, Optional
import uuid

from pydantic import BaseModel, Field

from schemas import DecisionOutput, MIN_SCALE_REPLICAS

EnvironmentTier = Literal["simulation", "staging", "production"]
PolicyVerdict = Literal["allow", "require_approval", "deny"]
RiskLevel = Literal["low", "medium", "high", "critical"]

# Strict per-agent RBAC permissions. Read-only agents cannot execute mutations.
AGENT_TOOL_PERMISSIONS: dict[str, set[str]] = {
    "monitor": set(),
    "diagnosis": {
        "query_logs",
        "get_metrics",
        "check_dependency_health",
        "query_traces",
        "get_dashboard_annotations",
        "inspect_pods",
        "inspect_deployment",
        "get_pod_logs",
        "get_recent_deployments",
        "inspect_demo_service",
    },
    "decision": set(),
    "policy": set(),
    "execution": {
        "restart_service",
        "scale_service",
        "rollback_deployment",
        "disable_fault",
        "restore_service_state",
        "page_oncall",
    },
    "verification": {
        "verify_slo",
        "get_metrics",
        "inspect_pods",
        "query_logs",
        "inspect_demo_service",
    },
    "report": set(),
}

MUTATING_TOOLS: set[str] = {
    "restart_service",
    "scale_service",
    "rollback_deployment",
    "disable_fault",
    "restore_service_state",
    "page_oncall",
}

DEFAULT_BLOCKED_SERVICES: set[str] = {
    "kube-apiserver",
    "etcd",
    "postgres-primary",
    "auth-core",
    "iam-root",
}

DISALLOWED_APPROVER_IDENTITIES: set[str] = {
    "llm",
    "agent",
    "system",
    "auto",
    "assistant",
    "bot",
    "policy",
    "execution",
}


def compute_action_digest(
    *,
    incident_id: str,
    thread_id: str,
    service: str,
    action: str,
    arguments: dict[str, Any],
    remediation_loop: int,
) -> str:
    """Compute canonical SHA-256 digest binding an approval to its exact execution context."""
    payload = json.dumps(
        {
            "incident_id": incident_id,
            "thread_id": thread_id,
            "service": service,
            "action": action,
            "arguments": arguments,
            "remediation_loop": remediation_loop,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class PolicyConfig(BaseModel):
    """Configurable deterministic safety policy."""

    environment: EnvironmentTier = "simulation"
    allowed_services: Optional[set[str]] = None  # None = allow any non-blocked service
    blocked_services: set[str] = Field(default_factory=lambda: set(DEFAULT_BLOCKED_SERVICES))
    allowed_namespaces: set[str] = Field(default_factory=lambda: {"default", "prod", "staging", "payments", "checkout"})
    max_replicas: int = Field(default=20, ge=1, le=100)
    high_risk_replica_threshold: int = Field(default=8, ge=2, le=100)
    high_risk_actions: set[str] = Field(default_factory=lambda: {"rollback_deployment"})
    require_approval_in_production: bool = True
    require_deploy_evidence_for_rollback: bool = True
    allow_automated_fix_on_dependency_failure: bool = False
    authorized_approvers: Optional[set[str]] = None  # None = any non-system human ID
    approval_ttl_seconds: int = Field(default=3600, ge=1, le=86400)


class PolicyDecision(BaseModel):
    """Deterministic policy verdict recorded into state & audit trail."""

    verdict: PolicyVerdict
    allowed: bool
    requires_approval: bool
    risk_level: RiskLevel
    action: str
    sanitized_arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: Optional[str] = None
    approved_by: Optional[str] = None
    reasons: list[str] = Field(default_factory=list)
    violated_rules: list[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ApprovalTicket(BaseModel):
    """Single-use, context-bound approval request emitted when `requires_approval=True`."""

    approval_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    thread_id: str
    service: str
    action: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    remediation_loop: int = 0
    action_digest: str
    risk_level: RiskLevel
    reasons: list[str] = Field(default_factory=list)
    diagnosis: Optional[dict[str, Any]] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str


class ApprovalRecord(BaseModel):
    """Immutable human approval or rejection record bound to an `ApprovalTicket`."""

    approval_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    thread_id: str = Field(min_length=1)
    service: str = Field(min_length=1)
    action: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    remediation_loop: int = 0
    action_digest: str = Field(min_length=1)
    approved: bool
    approver: str = Field(min_length=1)
    reason: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def build_approval_ticket(
    *,
    incident_id: str,
    thread_id: str,
    service: str,
    action: str,
    arguments: dict[str, Any],
    remediation_loop: int,
    risk_level: RiskLevel,
    reasons: list[str],
    diagnosis: Optional[dict[str, Any]] = None,
    ttl_seconds: int = 3600,
) -> ApprovalTicket:
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ttl_seconds)
    digest = compute_action_digest(
        incident_id=incident_id,
        thread_id=thread_id,
        service=service,
        action=action,
        arguments=arguments,
        remediation_loop=remediation_loop,
    )
    return ApprovalTicket(
        incident_id=incident_id,
        thread_id=thread_id,
        service=service,
        action=action,
        arguments=dict(arguments),
        remediation_loop=remediation_loop,
        action_digest=digest,
        risk_level=risk_level,
        reasons=list(reasons),
        diagnosis=diagnosis,
        created_at=now.isoformat(),
        expires_at=expires.isoformat(),
    )


def validate_approver_identity(approver: str, cfg: PolicyConfig) -> tuple[bool, str]:
    normalized = (approver or "").strip()
    if not normalized:
        return False, "Approver identity is empty."
    if normalized.lower() in DISALLOWED_APPROVER_IDENTITIES:
        return False, f"Approver identity '{normalized}' is a disallowed automated/system identity."
    if cfg.authorized_approvers is not None and normalized not in cfg.authorized_approvers:
        return False, f"Approver '{normalized}' is not in authorized_approvers."
    return True, "authorized"


def is_tool_permitted(agent_role: str, tool_name: str) -> tuple[bool, str]:
    """Check whether `agent_role` is allowed by RBAC policy to call `tool_name`."""
    allowed_tools = AGENT_TOOL_PERMISSIONS.get(agent_role)
    if allowed_tools is None:
        return False, f"Unknown agent role '{agent_role}'."
    if tool_name not in allowed_tools:
        return False, f"Agent role '{agent_role}' is not permitted to invoke tool '{tool_name}'."
    return True, "permitted"


def _has_deploy_evidence(diagnosis: dict[str, Any], tool_calls: list[Any]) -> bool:
    if (diagnosis.get("category") or "").lower() == "deployment_regression":
        return True
    text = " ".join(
        [
            str(diagnosis.get("hypothesis", "")),
            str(diagnosis.get("reasoning", "")),
            " ".join(str(r) for r in diagnosis.get("evidence_refs", [])),
        ]
    ).lower()
    if any(tok in text for tok in ("deploy", "deployment", "release", "rollout", "regression", "commit")):
        return True
    for tc in tool_calls:
        name = tc.get("tool_name") if isinstance(tc, dict) else getattr(tc, "tool_name", "")
        if name in ("get_recent_deployments", "inspect_deployment"):
            res = tc.get("result") if isinstance(tc, dict) else getattr(tc, "result", None)
            if isinstance(res, dict) and res.get("recent_deployments"):
                return True
    return False


def _verify_bound_approval(
    *,
    pending: dict[str, Any],
    approval_history: list[dict[str, Any]],
    consumed_ids: set[str],
    approval_decision: Optional[str],
    incident_id: str,
    thread_id: str,
    service: str,
    action_name: str,
    arguments: dict[str, Any],
    remediation_loop: int,
    cfg: PolicyConfig,
) -> tuple[str, list[str], list[str], Optional[ApprovalRecord]]:
    """
    Validate a pending approval against an immutable `ApprovalRecord`.
    Returns: ("none" | "approved" | "rejected" | "invalid", reasons, violated_rules, record)
    """
    if approval_decision is None and not approval_history:
        return "none", [], [], None

    approval_id = str(pending.get("approval_id") or "")
    if not approval_id:
        if approval_decision == "rejected":
            return "rejected", ["Human operator rejected proposed action."], ["human_rejected"], None
        return "invalid", ["Approval decision provided without a valid pending approval ticket."], ["missing_approval_ticket"], None

    if approval_id in consumed_ids:
        return (
            "invalid",
            [f"Approval ticket '{approval_id}' was already consumed; replay is forbidden."],
            ["approval_replay_detected"],
            None,
        )

    # Locate the matching ApprovalRecord for this approval_id.
    matching: Optional[ApprovalRecord] = None
    for raw in reversed(approval_history):
        if raw.get("approval_id") == approval_id:
            try:
                matching = ApprovalRecord.model_validate(raw)
            except Exception as exc:
                return "invalid", [f"Malformed approval record: {exc}"], ["invalid_approval_record"], None
            break

    if approval_decision == "rejected" or (matching is not None and not matching.approved):
        return (
            "rejected",
            ["Human operator rejected the proposed remediation action."],
            ["human_rejected"],
            matching,
        )

    if approval_decision != "approved" or matching is None:
        return (
            "invalid",
            ["Missing matching ApprovalRecord for approval decision."],
            ["missing_approval_record"],
            None,
        )

    # Check approver authorization.
    ok_user, user_msg = validate_approver_identity(matching.approver, cfg)
    if not ok_user:
        return "invalid", [user_msg], ["unauthorized_approver"], matching

    # Check ticket expiration.
    expires_raw = pending.get("expires_at")
    if expires_raw:
        try:
            expires_dt = datetime.fromisoformat(str(expires_raw))
            if datetime.now(timezone.utc) > expires_dt:
                return "invalid", [f"Approval ticket '{approval_id}' has expired."], ["approval_expired"], matching
        except Exception:
            return "invalid", ["Invalid approval expiration timestamp."], ["approval_expired"], matching

    # Strict context binding: incident_id, thread_id, service, action, arguments, loop, digest.
    expected_digest = compute_action_digest(
        incident_id=incident_id,
        thread_id=thread_id,
        service=service,
        action=action_name,
        arguments=arguments,
        remediation_loop=remediation_loop,
    )
    mismatches: list[str] = []
    if matching.incident_id != incident_id or pending.get("incident_id") != incident_id:
        mismatches.append("incident_id")
    if matching.thread_id != thread_id or pending.get("thread_id") != thread_id:
        mismatches.append("thread_id")
    if matching.service != service or pending.get("service") != service:
        mismatches.append("service")
    if matching.action != action_name or pending.get("action") != action_name:
        mismatches.append("action")
    if matching.arguments != arguments or pending.get("arguments") != arguments:
        mismatches.append("arguments")
    if matching.remediation_loop != remediation_loop or pending.get("remediation_loop") != remediation_loop:
        mismatches.append("remediation_loop")
    if matching.action_digest != expected_digest or pending.get("action_digest") != expected_digest:
        mismatches.append("action_digest")

    if mismatches:
        return (
            "invalid",
            [f"Approval binding mismatch on {mismatches}; cannot reuse approval across contexts."],
            ["approval_binding_mismatch"],
            matching,
        )

    return "approved", [f"Verified single-use approval '{approval_id}' by '{matching.approver}'."], [], matching


def evaluate_action_policy(
    proposed_action: dict[str, Any],
    state: dict[str, Any],
    config: Optional[PolicyConfig] = None,
    *,
    thread_id: Optional[str] = None,
) -> PolicyDecision:
    """
    Deterministically evaluate a Decision Agent proposal against operational
    and security policies before Execution Agent may touch any tool.
    """
    cfg = config or PolicyConfig()
    alert = state.get("alert") or {}
    diagnosis = state.get("diagnosis") or {}
    tool_calls = state.get("tool_calls") or []
    severity = str(alert.get("severity", "medium")).lower()
    incident_id = str(alert.get("alert_id") or "")
    effective_thread_id = str(thread_id or state.get("thread_id") or "default")
    remediation_loop = int(state.get("remediation_loops", 0))

    reasons: list[str] = []
    violated_rules: list[str] = []

    # 1. Validate action & argument schema.
    try:
        validated = DecisionOutput.model_validate(
            {
                "action": proposed_action.get("action"),
                "arguments": proposed_action.get("arguments"),
                "reasoning": proposed_action.get("reasoning") or "policy evaluation",
                "confidence": proposed_action.get("confidence", 0.5),
            }
        )
    except Exception as exc:
        return PolicyDecision(
            verdict="deny",
            allowed=False,
            requires_approval=False,
            risk_level="high",
            action=str(proposed_action.get("action") or "unknown"),
            reasons=[f"Schema/argument validation failed: {exc}"],
            violated_rules=["invalid_action_or_arguments"],
        )

    action_name = validated.action
    args = dict(validated.arguments)
    target_service = str(args["service"])

    # 2. RBAC check for execution agent.
    permitted, perm_msg = is_tool_permitted("execution", action_name)
    if not permitted:
        return PolicyDecision(
            verdict="deny",
            allowed=False,
            requires_approval=False,
            risk_level="critical",
            action=action_name,
            sanitized_arguments=args,
            reasons=[perm_msg],
            violated_rules=["rbac_permission_denied"],
        )

    # Human escalation (`page_oncall`) is always allowed by policy.
    if action_name == "page_oncall":
        return PolicyDecision(
            verdict="allow",
            allowed=True,
            requires_approval=False,
            risk_level="low",
            action=action_name,
            sanitized_arguments=args,
            reasons=["Human escalation (page_oncall) is non-destructive and always permitted."],
        )

    # 3. Service allowlist & protected service blocklist.
    if target_service in cfg.blocked_services:
        violated_rules.append("blocked_critical_service")
        reasons.append(f"Service '{target_service}' is in protected blocklist; automated remediation is forbidden.")

    if cfg.allowed_services is not None and target_service not in cfg.allowed_services:
        violated_rules.append("service_not_in_allowlist")
        reasons.append(f"Service '{target_service}' is not in the permitted automation allowlist.")

    # Target service must match the incident's service (prevents cross-service blast radius).
    alert_service = str(alert.get("service", ""))
    if alert_service and target_service != alert_service:
        violated_rules.append("cross_service_target_mismatch")
        reasons.append(
            f"Proposed action targets '{target_service}', which does not match incident service '{alert_service}'."
        )

    # 4. Resource limits check.
    if action_name == "scale_service":
        replicas = int(args["replicas"])
        if replicas < MIN_SCALE_REPLICAS or replicas > cfg.max_replicas:
            violated_rules.append("replica_limit_exceeded")
            reasons.append(
                f"Requested replicas={replicas} exceeds policy limit ({MIN_SCALE_REPLICAS}..{cfg.max_replicas})."
            )

    # 5. Evidence & operational safety rules.
    if action_name == "rollback_deployment" and cfg.require_deploy_evidence_for_rollback:
        if not _has_deploy_evidence(diagnosis, tool_calls):
            violated_rules.append("rollback_without_deploy_evidence")
            reasons.append(
                "Policy forbids rollback_deployment without deployment-regression evidence in diagnosis or tool history."
            )

    if (
        not cfg.allow_automated_fix_on_dependency_failure
        and (diagnosis.get("category") or "").lower() == "dependency"
    ):
        violated_rules.append("automated_remediation_on_dependency_failure")
        reasons.append(
            "Automated restart/scale/rollback is disallowed when root cause is upstream dependency degradation."
        )

    if violated_rules:
        return PolicyDecision(
            verdict="deny",
            allowed=False,
            requires_approval=False,
            risk_level="high",
            action=action_name,
            sanitized_arguments=args,
            reasons=reasons,
            violated_rules=violated_rules,
        )

    # 6. Risk classification & single-use context-bound human approval gate.
    risk_level: RiskLevel = "medium"
    approval_reasons: list[str] = []

    if action_name in cfg.high_risk_actions:
        risk_level = "high"
        approval_reasons.append(f"Action '{action_name}' is classified as high-risk.")
    if action_name == "scale_service" and int(args["replicas"]) >= cfg.high_risk_replica_threshold:
        risk_level = "high"
        approval_reasons.append(
            f"Scaling to {args['replicas']} replicas (>= {cfg.high_risk_replica_threshold}) requires human approval."
        )
    if severity == "critical":
        risk_level = "critical"
        approval_reasons.append("Critical-severity incident requires human approval before automated mutation.")
    if cfg.environment == "production" and cfg.require_approval_in_production:
        if risk_level == "medium":
            risk_level = "high"
        approval_reasons.append("Production policy requires human approval for mutating infrastructure actions.")

    if approval_reasons:
        pending = state.get("pending_approval") or {}
        approval_status, bind_reasons, bind_violations, record = _verify_bound_approval(
            pending=pending,
            approval_history=list(state.get("approval_history") or []),
            consumed_ids=set(state.get("consumed_approval_ids") or []),
            approval_decision=state.get("approval_decision"),
            incident_id=incident_id,
            thread_id=effective_thread_id,
            service=target_service,
            action_name=action_name,
            arguments=args,
            remediation_loop=remediation_loop,
            cfg=cfg,
        )
        if approval_status == "approved" and record is not None:
            return PolicyDecision(
                verdict="allow",
                allowed=True,
                requires_approval=False,
                risk_level=risk_level,
                action=action_name,
                sanitized_arguments=args,
                approval_id=record.approval_id,
                approved_by=record.approver,
                reasons=bind_reasons + approval_reasons,
            )
        if approval_status in ("rejected", "invalid"):
            return PolicyDecision(
                verdict="deny",
                allowed=False,
                requires_approval=False,
                risk_level=risk_level,
                action=action_name,
                sanitized_arguments=args,
                approval_id=pending.get("approval_id"),
                approved_by=record.approver if record else None,
                reasons=bind_reasons,
                violated_rules=bind_violations,
            )

        return PolicyDecision(
            verdict="require_approval",
            allowed=False,
            requires_approval=True,
            risk_level=risk_level,
            action=action_name,
            sanitized_arguments=args,
            reasons=approval_reasons,
        )

    return PolicyDecision(
        verdict="allow",
        allowed=True,
        requires_approval=False,
        risk_level=risk_level,
        action=action_name,
        sanitized_arguments=args,
        reasons=["Action satisfies all deterministic safety, RBAC, and resource limits."],
    )
