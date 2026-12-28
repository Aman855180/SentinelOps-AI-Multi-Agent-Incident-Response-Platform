"""
agents.py
---------
LangGraph node implementations integrating:
- Clean LLM & AdapterBundle dependency injection
- Deterministic Policy & Safety Gate (`policy_agent`, Agent 6)
- Guarded dual-mode tool execution (RBAC, Pydantic validation, timeouts,
  idempotency protection, log sanitization, audit logging)
- Independent SLO verification, escalation preservation, and bounded retries.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
import time
from typing import Any, Optional

from langchain_core.runnables import RunnableConfig

from adapters.registry import AdapterBundle, create_adapter_bundle
from investigators import INVESTIGATOR_NODES
from llm_client import BaseLLMClient, get_llm_client
from memory import HistoricalIncidentRecord, IncidentMemoryStore
from policy import PolicyConfig, build_approval_ticket, evaluate_action_policy
from schemas import DecisionOutput, RemediationPlan, TelemetryAlertModel
from state import AgentDecision, IncidentState, IncidentStatus, ToolCall
from tools import (
    get_current_simulation_context,
    is_within_slo,
    verify_slo as _default_verify_slo,
)

# Kept at module scope so tests may monkeypatch `agents.verify_slo` if needed.
verify_slo = _default_verify_slo

MAX_REMEDIATION_LOOPS = 2
MAX_INVESTIGATION_ROUNDS = 2


def resolve_memory_store(
    config: Optional[RunnableConfig] = None,
    default_store: Optional[IncidentMemoryStore] = None,
) -> Optional[IncidentMemoryStore]:
    if config:
        configurable = config.get("configurable") or {}
        if configurable.get("memory_store") is not None:
            return configurable["memory_store"]
    return default_store


def resolve_llm(
    config: Optional[RunnableConfig] = None,
    default_llm: Optional[BaseLLMClient] = None,
) -> BaseLLMClient:
    """Resolve the LLM client from RunnableConfig -> injected default -> env."""
    if config:
        configurable = config.get("configurable") or {}
        if configurable.get("llm_client") is not None:
            return configurable["llm_client"]
    if default_llm is not None:
        return default_llm
    return get_llm_client()


def resolve_adapter_bundle(
    config: Optional[RunnableConfig] = None,
    default_bundle: Optional[AdapterBundle] = None,
) -> AdapterBundle:
    """Resolve the per-run AdapterBundle from RunnableConfig -> injected default -> simulation."""
    if config:
        configurable = config.get("configurable") or {}
        if configurable.get("adapter_bundle") is not None:
            return configurable["adapter_bundle"]
    if default_bundle is not None:
        return default_bundle
    return create_adapter_bundle(
        mode="simulation",
        sim_context=get_current_simulation_context(),
    )


def resolve_policy_config(
    config: Optional[RunnableConfig] = None,
    default_policy: Optional[PolicyConfig] = None,
) -> PolicyConfig:
    if config:
        configurable = config.get("configurable") or {}
        if configurable.get("policy_config") is not None:
            return configurable["policy_config"]
    if default_policy is not None:
        return default_policy
    return PolicyConfig()


def _record_tool_call(fn, **kwargs) -> tuple[Any, ToolCall]:
    """Direct LangChain @tool invocation helper (used for monkeypatched verify_slo)."""
    start = time.perf_counter()
    try:
        result = fn.invoke(kwargs)
        latency_ms = (time.perf_counter() - start) * 1000.0
        success = not (isinstance(result, dict) and result.get("success") is False)
        return result, ToolCall(
            tool_name=fn.name,
            arguments=kwargs,
            result=result,
            success=success,
            latency_ms=latency_ms,
            error=None if success else result.get("error"),
        )
    except Exception as exc:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return None, ToolCall(
            tool_name=fn.name,
            arguments=kwargs,
            result=None,
            success=False,
            latency_ms=latency_ms,
            error=str(exc),
        )


def _execute_via_bundle(
    bundle: AdapterBundle,
    agent_role: str,
    tool_name: str,
    *,
    idempotency_key: Optional[str] = None,
    **kwargs: Any,
) -> tuple[dict[str, Any], ToolCall, list[dict[str, Any]]]:
    """Execute a tool through `AdapterBundle` and convert to `ToolCall` + audit entry."""
    prior_len = len(bundle.runtime.audit_log)
    res = bundle.execute(
        agent_role=agent_role,
        tool_name=tool_name,
        arguments=kwargs,
        idempotency_key=idempotency_key,
    )
    new_audits = [rec.model_dump() for rec in bundle.runtime.audit_log[prior_len:]]
    result_payload = dict(res.data) if res.data else {"error": res.error, "mode": res.mode}
    result_payload.setdefault("timed_out", res.timed_out)
    result_payload.setdefault("cancellation_guaranteed", res.cancellation_guaranteed)
    result_payload.setdefault("uncertain_mutation", res.uncertain_mutation)
    tc = ToolCall(
        tool_name=tool_name,
        arguments=kwargs,
        result=result_payload,
        success=res.success,
        latency_ms=res.latency_ms,
        error=res.error,
    )
    return result_payload, tc, new_audits


# ---------------------------------------------------------------------
# 1. Ingestion Agent (Agent 1)
# ---------------------------------------------------------------------

def ingestion_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    memory_store: Optional[IncidentMemoryStore] = None,
) -> dict[str, Any]:
    raw_alert = state["alert"]
    normalized = TelemetryAlertModel.model_validate(raw_alert).model_dump()
    incident_id = normalized["alert_id"]
    started_at = state.get("started_at") or datetime.now(timezone.utc).isoformat()

    store = resolve_memory_store(config, memory_store)
    is_dup = False
    dup_of: Optional[str] = None
    if store is not None:
        is_dup, dup_of = store.register_alert_or_detect_duplicate(
            incident_id=incident_id,
            service=normalized["service"],
            metric=normalized["metric"],
        )

    ingested = {
        "incident_id": incident_id,
        "service": normalized["service"],
        "metric": normalized["metric"],
        "value": normalized["value"],
        "threshold": normalized["threshold"],
        "severity": normalized["severity"],
        "ingested_at": started_at,
        "source": (normalized.get("raw_payload") or {}).get("source", "telemetry"),
    }

    if is_dup:
        decision = AgentDecision(
            agent="ingestion",
            reasoning=f"Alert '{incident_id}' duplicates active incident '{dup_of}' on {normalized['service']}:{normalized['metric']}.",
            decision=f"duplicate of {dup_of}",
        )
        return {
            "status": IncidentStatus.DUPLICATE.value,
            "started_at": started_at,
            "ingested_alert": ingested,
            "is_duplicate": True,
            "duplicate_of": dup_of,
            "escalation_reason": f"Deduplicated against active incident {dup_of}.",
            "decisions": [decision],
        }

    decision = AgentDecision(
        agent="ingestion",
        reasoning=f"Normalized alert {incident_id} for {normalized['service']} ({normalized['metric']}={normalized['value']} vs {normalized['threshold']}).",
        decision=f"ingested {incident_id}",
    )
    return {
        "status": IncidentStatus.INGESTING.value,
        "started_at": started_at,
        "ingested_alert": ingested,
        "is_duplicate": False,
        "duplicate_of": None,
        "decisions": [decision],
    }


# ---------------------------------------------------------------------
# 2. Triage Agent (Agent 2 — preserves `monitor` role compatibility)
# ---------------------------------------------------------------------

def triage_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    llm_client: Optional[BaseLLMClient] = None,
) -> dict[str, Any]:
    llm = resolve_llm(config, llm_client)
    alert = state["alert"]
    response = llm.monitor(alert=alert)

    raw_plan = response.get("investigation_plan") or []
    plan = [node for node in raw_plan if node in INVESTIGATOR_NODES]
    if not plan:
        plan = ["log_investigator", "metrics_investigator", "dependency_investigator"]

    decision = AgentDecision(
        agent="monitor",
        reasoning=response["reasoning"],
        decision=response["decision"],
        validation_failed=bool(response.get("validation_failed", False)),
    )
    triage_payload = {
        "is_genuine": response.get("is_genuine", True),
        "severity": response.get("severity", alert["severity"]),
        "urgency": response.get("urgency", "normal"),
        "impact_summary": response.get("impact_summary", ""),
        "immediate_escalation": bool(response.get("immediate_escalation", False)),
        "investigation_plan": plan,
    }
    return {
        "status": IncidentStatus.INVESTIGATING.value,
        "triage_result": triage_payload,
        "investigation_plan": plan,
        "investigation_rounds": 1,
        "decisions": [decision],
        "messages": [{"role": "system", "agent": "monitor", "content": response["decision"]}],
    }


# Backward-compatible alias for direct unit callers.
monitor_agent = triage_agent


# ---------------------------------------------------------------------
# 4. Root Cause Analysis Agent (Agent 4 — aggregates parallel investigators)
# ---------------------------------------------------------------------

def rca_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    llm_client: Optional[BaseLLMClient] = None,
    adapter_bundle: Optional[AdapterBundle] = None,
    max_investigation_rounds: int = MAX_INVESTIGATION_ROUNDS,
) -> dict[str, Any]:
    llm = resolve_llm(config, llm_client)
    bundle = resolve_adapter_bundle(config, adapter_bundle)
    alert = state["alert"]
    service = alert["service"]
    is_reinvestigation = state.get("status") == IncidentStatus.REINVESTIGATING.value
    findings = dict(state.get("investigation_findings") or {})

    tool_calls: list[ToolCall] = []
    audits: list[dict[str, Any]] = []

    # During reinvestigation (after failed SLO verification), refresh metrics & logs cleanly.
    if is_reinvestigation or not findings:
        logs_res, tc1, a1 = _execute_via_bundle(bundle, "diagnosis", "query_logs", service=service, minutes=15)
        met_res, tc2, a2 = _execute_via_bundle(bundle, "diagnosis", "get_metrics", service=service, metric=alert["metric"])
        dep_res, tc3, a3 = _execute_via_bundle(bundle, "diagnosis", "check_dependency_health", service=service)
        tool_calls.extend([tc1, tc2, tc3])
        audits.extend(a1 + a2 + a3)
        logs_payload = logs_res if tc1.success else None
        metrics_payload = met_res if tc2.success else None
        deps_payload = dep_res if tc3.success else None
        findings.update(
            {
                "logs": {"success": tc1.success, "error_lines": (logs_res or {}).get("error_lines", []), "raw": logs_payload},
                "metrics": {"success": tc2.success, "current_value": (met_res or {}).get("current_value"), "raw": metrics_payload},
                "dependencies": {"success": tc3.success, "dependencies": (dep_res or {}).get("dependencies", {}), "raw": deps_payload},
            }
        )
    else:
        logs_entry = findings.get("logs") or {}
        met_entry = findings.get("metrics") or {}
        dep_entry = findings.get("dependencies") or {}
        logs_payload = logs_entry.get("raw") if logs_entry.get("success") else None
        metrics_payload = met_entry.get("raw") if met_entry.get("success") else None
        deps_payload = dep_entry.get("raw") if dep_entry.get("success") else None

    diagnosis = llm.diagnose(
        alert=alert,
        logs=logs_payload,
        metrics=metrics_payload,
        dependencies=deps_payload,
        previous_attempts=state.get("failed_actions") or None,
        memory=state.get("memory") or None,
    )

    # Enrich diagnosis evidence with deployment/historical/live provenance findings without altering core hypothesis.
    evidence_refs = list(diagnosis.get("evidence_refs") or [])
    for domain_key in ("metrics", "logs", "dependencies"):
        entry = findings.get(domain_key) or {}
        src = entry.get("evidence_source") or (entry.get("raw") or {}).get("evidence_source")
        qry = entry.get("query") or (entry.get("raw") or {}).get("query")
        obs = entry.get("observed_at") or (entry.get("raw") or {}).get("observed_at")
        if src:
            prov = f"provenance:{domain_key}={src}"
            if qry:
                prov += f" query={qry[:100]}"
            if obs:
                prov += f" at={obs}"
            if prov not in evidence_refs:
                evidence_refs.append(prov)
        for fault_name in entry.get("active_faults") or []:
            tag = f"active_fault:{fault_name}"
            if tag not in evidence_refs:
                evidence_refs.append(tag)
        for ds_svc, ds_faults in (entry.get("downstream_faults") or {}).items():
            for ds_f in ds_faults or []:
                tag = f"downstream_fault:{ds_svc}:{ds_f}"
                if tag not in evidence_refs:
                    evidence_refs.append(tag)
        chain = entry.get("dependency_chain") or []
        if len(chain) > 1:
            chain_tag = f"dependency_chain:{'->'.join(chain)}"
            if chain_tag not in evidence_refs:
                evidence_refs.append(chain_tag)
    dep_hist = findings.get("deployments") or {}
    if dep_hist.get("recent_within_2h"):
        versions = [d.get("version") for d in dep_hist["recent_within_2h"]]
        evidence_refs.append(f"recent_deployments={versions}")
    hist_entry = findings.get("historical") or {}
    if hist_entry.get("similar_incidents"):
        evidence_refs.append(f"historical_matches={len(hist_entry['similar_incidents'])}")
    diagnosis["evidence_refs"] = evidence_refs

    # Dynamic follow-up investigation request (bounded by max_investigation_rounds).
    current_round = int(state.get("investigation_rounds", 1))
    requested = [
        inv for inv in (diagnosis.get("requested_investigators") or [])
        if inv in INVESTIGATOR_NODES
    ]
    already_ran_keys = set(findings.keys())
    domain_map = {
        "log_investigator": "logs",
        "metrics_investigator": "metrics",
        "dependency_investigator": "dependencies",
        "deployment_investigator": "deployments",
        "historical_investigator": "historical",
    }
    unrun_requested = [inv for inv in requested if domain_map[inv] not in already_ran_keys]
    needs_more = bool(diagnosis.get("needs_more_evidence") and unrun_requested and current_round < max_investigation_rounds)

    decision = AgentDecision(
        agent="diagnosis",
        reasoning=diagnosis["reasoning"],
        decision=diagnosis["hypothesis"],
        confidence=diagnosis["confidence"],
        validation_failed=bool(diagnosis.get("validation_failed", False)),
    )

    prefix = "reinvestigation" if is_reinvestigation else "initial"
    memory_note = (
        f"[{service}][{prefix}] hypothesis='{diagnosis['hypothesis']}' "
        f"confidence={diagnosis['confidence']}"
    )

    dep_entry = findings.get("dependencies") or {}
    my_active_faults = list(dep_entry.get("active_faults") or [])
    downstream_faults = dict(dep_entry.get("downstream_faults") or {})
    parent_incident_id = state.get("parent_incident_id")
    correlation_reason = state.get("correlation_reason")

    next_status = IncidentStatus.INVESTIGATING.value if needs_more else IncidentStatus.DIAGNOSING.value
    decisions_out = [decision]
    if not needs_more and not is_reinvestigation and parent_incident_id and not my_active_faults:
        if downstream_faults:
            diagnosis["category"] = "dependency"
            correlation_reason = (
                correlation_reason
                or f"Cascading impact from downstream fault(s) {downstream_faults} (root incident {parent_incident_id}); skipping duplicate remediation."
            )
            next_status = IncidentStatus.CORRELATED.value
            decisions_out.append(
                AgentDecision(
                    agent="correlation",
                    reasoning=correlation_reason,
                    decision="correlated: suppress duplicate remediation; await root recovery + independent verify",
                    confidence=diagnosis["confidence"],
                )
            )
        else:
            diagnosis["category"] = "dependency"
            correlation_reason = (
                correlation_reason
                or f"Correlated with downstream root incident {parent_incident_id}; routing directly to independent SLO verification."
            )
            next_status = IncidentStatus.VERIFYING.value
            decisions_out.append(
                AgentDecision(
                    agent="correlation",
                    reasoning=correlation_reason,
                    decision="correlated: verify secondary recovery independently",
                    confidence=diagnosis["confidence"],
                )
            )

    out: dict[str, Any] = {
        "status": next_status,
        "diagnosis": diagnosis,
        "hypotheses": list(diagnosis.get("hypotheses") or []),
        "tool_calls": tool_calls,
        "decisions": decisions_out,
        "memory": [memory_note],
        "audit_log": audits,
    }
    if correlation_reason is not None:
        out["correlation_reason"] = correlation_reason
    if needs_more:
        out["investigation_plan"] = unrun_requested
        out["investigation_rounds"] = current_round + 1
    return out


# Backward-compatible alias for direct unit callers.
diagnosis_agent = rca_agent


# ---------------------------------------------------------------------
# 5. Remediation Planner & Reflection Agents (Agent 5 + Critic)
# ---------------------------------------------------------------------

def planner_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    llm_client: Optional[BaseLLMClient] = None,
) -> dict[str, Any]:
    llm = resolve_llm(config, llm_client)
    diagnosis = state.get("diagnosis") or {}
    alert = state["alert"]

    action = llm.decide_action(
        diagnosis=diagnosis,
        severity=alert["severity"],
        service=alert["service"],
        previous_attempts=state.get("failed_actions") or None,
    )

    action_name = action["action"]
    is_destructive = action_name in ("rollback_deployment", "restart_service")
    risk_level = (
        "high"
        if action_name in ("rollback_deployment", "restore_service_state")
        else ("low" if action_name == "page_oncall" else "medium")
    )
    alternatives = [
        alt
        for alt in (
            "disable_fault",
            "restore_service_state",
            "scale_service",
            "restart_service",
            "rollback_deployment",
            "page_oncall",
        )
        if alt != action_name
    ]
    plan = RemediationPlan(
        action=action_name,
        arguments=dict(action["arguments"]),
        reasoning=action["reasoning"],
        confidence=float(action.get("confidence", 0.5)),
        expected_outcome=(
            "Escalate to human on-call engineer for investigation."
            if action_name == "page_oncall"
            else f"Restore {alert['metric']} <= {alert['threshold']} on {alert['service']}."
        ),
        risk_level=risk_level,
        blast_radius=f"service:{alert['service']}",
        is_destructive=is_destructive,
        alternatives=alternatives[:2],
        verification_criteria={
            "service": alert["service"],
            "metric": alert["metric"],
            "threshold": alert["threshold"],
            "comparison": "lte",
        },
    )

    decision = AgentDecision(
        agent="decision",
        reasoning=action["reasoning"],
        decision=f"{action['action']}({action['arguments']})",
        confidence=action.get("confidence"),
        validation_failed=bool(action.get("validation_failed", False)),
    )

    return {
        "status": IncidentStatus.PLANNING.value,
        "remediation_plan": plan.model_dump(),
        "chosen_action": action,
        "approval_decision": None,  # Reset prior approval flag on new plan.
        "decisions": [decision],
    }


decision_agent = planner_agent


def reflection_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    llm_client: Optional[BaseLLMClient] = None,
) -> dict[str, Any]:
    llm = resolve_llm(config, llm_client)
    diagnosis = state.get("diagnosis") or {}
    plan = state.get("remediation_plan") or state.get("chosen_action") or {}
    findings = state.get("investigation_findings") or {}
    prior = state.get("failed_actions") or None

    reflection = llm.reflect(
        diagnosis=diagnosis,
        plan=plan,
        findings=findings,
        previous_attempts=prior,
    )

    chosen_action = dict(state.get("chosen_action") or {})
    if reflection.get("should_escalate"):
        alert = state["alert"]
        chosen_action = {
            "action": "page_oncall",
            "arguments": {
                "service": alert["service"],
                "severity": alert["severity"],
                "summary": f"Reflection escalated plan: {reflection.get('critique')}",
            },
            "reasoning": reflection.get("critique", "Reflection flagged escalation."),
            "confidence": float(diagnosis.get("confidence", 0.3)),
            "validation_failed": False,
        }

    decision = AgentDecision(
        agent="reflection",
        reasoning=reflection.get("critique", "Reviewed plan."),
        decision="reflect: escalate" if reflection.get("should_escalate") else (
            "reflect: approved" if reflection.get("approved", True) else "reflect: flagged"
        ),
        validation_failed=bool(reflection.get("validation_failed", False)),
    )
    return {
        "status": IncidentStatus.REFLECTING.value,
        "reflection_result": reflection,
        "chosen_action": chosen_action,
        "decisions": [decision],
    }


# ---------------------------------------------------------------------
# 4. Policy & Safety Agent (Agent 6)
# ---------------------------------------------------------------------

def policy_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    policy_config: Optional[PolicyConfig] = None,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    cfg = resolve_policy_config(config, policy_config)
    bundle = resolve_adapter_bundle(config, adapter_bundle)
    proposed = state.get("chosen_action") or {}
    thread_id = str(
        ((config or {}).get("configurable") or {}).get("thread_id")
        or state.get("thread_id")
        or "default"
    )
    verdict = evaluate_action_policy(proposed, state, cfg, thread_id=thread_id)

    policy_audit = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_role": "policy",
        "action": verdict.action,
        "verdict": verdict.verdict,
        "risk_level": verdict.risk_level,
        "allowed": verdict.allowed,
        "requires_approval": verdict.requires_approval,
        "approval_id": verdict.approval_id,
        "approved_by": verdict.approved_by,
        "violated_rules": verdict.violated_rules,
        "reasons": verdict.reasons,
    }

    if verdict.verdict == "allow":
        updated_action = dict(proposed)
        updated_action["arguments"] = dict(verdict.sanitized_arguments)
        decision = AgentDecision(
            agent="policy",
            reasoning="; ".join(verdict.reasons),
            decision=f"allow {verdict.action} (risk={verdict.risk_level})",
        )
        out: dict[str, Any] = {
            "status": IncidentStatus.POLICY_CHECKING.value,
            "thread_id": thread_id,
            "chosen_action": updated_action,
            "policy_decision": verdict.model_dump(),
            "pending_approval": None,
            "approval_decision": None,
            "decisions": [decision],
            "audit_log": [policy_audit],
        }
        if verdict.approval_id:
            out["consumed_approval_ids"] = [verdict.approval_id]
        return out

    if verdict.verdict == "require_approval":
        alert = state["alert"]
        ticket = build_approval_ticket(
            incident_id=str(alert["alert_id"]),
            thread_id=thread_id,
            service=str(verdict.sanitized_arguments["service"]),
            action=verdict.action,
            arguments=dict(verdict.sanitized_arguments),
            remediation_loop=int(state.get("remediation_loops", 0)),
            risk_level=verdict.risk_level,
            reasons=verdict.reasons,
            diagnosis=state.get("diagnosis"),
            ttl_seconds=cfg.approval_ttl_seconds,
        )
        decision = AgentDecision(
            agent="policy",
            reasoning="; ".join(verdict.reasons),
            decision=f"awaiting_approval: {verdict.action} (risk={verdict.risk_level})",
        )
        return {
            "status": IncidentStatus.AWAITING_APPROVAL.value,
            "thread_id": thread_id,
            "policy_decision": verdict.model_dump(),
            "pending_approval": ticket.model_dump(),
            "decisions": [decision],
            "audit_log": [policy_audit],
        }

    # Verdict == "deny": block unsafe/rejected action and escalate cleanly to human on-call.
    alert = state["alert"]
    reason_summary = "; ".join(verdict.reasons)
    page_res, page_tc, page_audits = _execute_via_bundle(
        bundle,
        "execution",
        "page_oncall",
        idempotency_key=f"{alert['alert_id']}:policy-deny-page:{state.get('remediation_loops', 0)}",
        service=alert["service"],
        severity=alert["severity"],
        summary=f"Policy denied '{verdict.action}': {reason_summary}",
    )
    decision = AgentDecision(
        agent="policy",
        reasoning=reason_summary,
        decision=f"deny {verdict.action} — escalating ({', '.join(verdict.violated_rules)})",
    )
    deny_out: dict[str, Any] = {
        "status": IncidentStatus.ESCALATED.value,
        "thread_id": thread_id,
        "policy_decision": verdict.model_dump(),
        "pending_approval": None,
        "execution_result": page_res,
        "escalation_reason": reason_summary,
        "tool_calls": [page_tc],
        "decisions": [decision],
        "failed_actions": [
            {
                "stage": "policy",
                "action": verdict.action,
                "arguments": verdict.sanitized_arguments,
                "violated_rules": verdict.violated_rules,
                "reason": reason_summary,
            }
        ],
        "audit_log": [policy_audit] + page_audits,
    }
    if verdict.approval_id:
        deny_out["consumed_approval_ids"] = [verdict.approval_id]
    return deny_out


# ---------------------------------------------------------------------
# 5. Execution Agent
# ---------------------------------------------------------------------

def execution_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    bundle = resolve_adapter_bundle(config, adapter_bundle)
    raw_action = state.get("chosen_action") or {}
    policy_decision = state.get("policy_decision")
    tool_calls: list[ToolCall] = []
    decisions: list[AgentDecision] = []
    audits: list[dict[str, Any]] = []
    alert = state["alert"]
    service = alert["service"]
    severity = alert["severity"]
    loop_idx = state.get("remediation_loops", 0)

    # Defense-in-depth: never execute if rejected or missing policy approval.
    if state.get("approval_decision") == "rejected":
        reason = "Blocked execution: human approval was rejected."
        decisions.append(AgentDecision(agent="execution", reasoning=reason, decision="escalate: rejected"))
        page_res, page_tc, page_audits = _execute_via_bundle(
            bundle,
            "execution",
            "page_oncall",
            idempotency_key=f"{alert['alert_id']}:exec-rejected:{loop_idx}",
            service=service,
            severity="high",
            summary=reason,
        )
        tool_calls.append(page_tc)
        audits.extend(page_audits)
        return {
            "status": IncidentStatus.ESCALATED.value,
            "execution_result": page_res,
            "escalation_reason": reason,
            "tool_calls": tool_calls,
            "decisions": decisions,
            "audit_log": audits,
        }

    if policy_decision is not None and (not policy_decision.get("allowed") or policy_decision.get("requires_approval")):
        reason = "Blocked execution: missing policy approval."
        decisions.append(AgentDecision(agent="execution", reasoning=reason, decision="escalate: policy block"))
        page_res, page_tc, page_audits = _execute_via_bundle(
            bundle,
            "execution",
            "page_oncall",
            idempotency_key=f"{alert['alert_id']}:exec-policy-block:{loop_idx}",
            service=service,
            severity="high",
            summary=reason,
        )
        tool_calls.append(page_tc)
        audits.extend(page_audits)
        return {
            "status": IncidentStatus.ESCALATED.value,
            "execution_result": page_res,
            "escalation_reason": reason,
            "tool_calls": tool_calls,
            "decisions": decisions,
            "audit_log": audits,
        }

    # Validate action & arguments with Pydantic before touching any adapter.
    try:
        validated = DecisionOutput.model_validate(
            {
                "action": raw_action.get("action"),
                "arguments": raw_action.get("arguments"),
                "reasoning": raw_action.get("reasoning") or "validated action",
                "confidence": raw_action.get("confidence", 0.5),
            }
        )
        action_name = validated.action
        action_args = dict(validated.arguments)
    except Exception as exc:
        decisions.append(
            AgentDecision(
                agent="execution",
                reasoning=f"Rejected invalid/unregistered action '{raw_action.get('action')}': {exc}",
                decision="escalate: invalid action or arguments",
            )
        )
        result, tc, page_audits = _execute_via_bundle(
            bundle,
            "execution",
            "page_oncall",
            idempotency_key=f"{alert['alert_id']}:invalid-action:{loop_idx}",
            service=service,
            severity="high",
            summary=f"Rejected unsafe or malformed action '{raw_action.get('action')}' — needs human review.",
        )
        tool_calls.append(tc)
        audits.extend(page_audits)
        return {
            "status": IncidentStatus.ESCALATED.value,
            "execution_result": result,
            "escalation_reason": f"Invalid action/arguments: {exc}",
            "tool_calls": tool_calls,
            "decisions": decisions,
            "audit_log": audits,
        }

    base_idem = f"{alert['alert_id']}:{action_name}:loop-{loop_idx}"
    result, tc, a1 = _execute_via_bundle(
        bundle,
        "execution",
        action_name,
        idempotency_key=f"{base_idem}:attempt-1",
        **action_args,
    )
    tool_calls.append(tc)
    audits.extend(a1)

    # Human escalation path: paging on-call MUST remain ESCALATED, never RESOLVED.
    if action_name == "page_oncall":
        if not tc.success:
            decisions.append(
                AgentDecision(
                    agent="execution",
                    reasoning=f"First attempt at page_oncall failed: {tc.error}. Retrying once.",
                    decision="retry",
                )
            )
            retry_result, retry_tc, a2 = _execute_via_bundle(
                bundle,
                "execution",
                action_name,
                idempotency_key=f"{base_idem}:attempt-2",
                **action_args,
            )
            tool_calls.append(retry_tc)
            audits.extend(a2)
            result = retry_result
            if not retry_tc.success:
                decisions.append(
                    AgentDecision(
                        agent="execution",
                        reasoning="page_oncall failed twice; marking escalation delivery failure.",
                        decision="escalation failed",
                    )
                )
                return {
                    "status": IncidentStatus.ESCALATED.value,
                    "execution_result": result,
                    "escalation_reason": f"page_oncall delivery failed: {retry_tc.error}",
                    "retry_count": state.get("retry_count", 0) + 1,
                    "tool_calls": tool_calls,
                    "decisions": decisions,
                    "audit_log": audits,
                }
        decisions.append(
            AgentDecision(
                agent="execution",
                reasoning="On-call engineer paged; handing off for human resolution.",
                decision="escalated to human on-call",
            )
        )
        return {
            "status": IncidentStatus.ESCALATED.value,
            "execution_result": result,
            "escalation_reason": action_args.get("summary", "Escalated via page_oncall."),
            "retry_count": state.get("retry_count", 0) + (1 if len(tool_calls) > 1 else 0),
            "tool_calls": tool_calls,
            "decisions": decisions,
            "audit_log": audits,
        }

    # Automated remediation path: never auto-retry an uncertain timed-out mutation.
    if not tc.success:
        if isinstance(result, dict) and result.get("uncertain_mutation"):
            reason = (
                f"Mutating action '{action_name}' timed out without guaranteed cancellation; "
                "quarantined to prevent duplicate infrastructure side effects."
            )
            decisions.append(AgentDecision(agent="execution", reasoning=reason, decision="escalate: uncertain timeout"))
            page_result, page_tc, a_esc = _execute_via_bundle(
                bundle,
                "execution",
                "page_oncall",
                idempotency_key=f"{base_idem}:uncertain-timeout",
                service=service,
                severity=severity,
                summary=reason,
            )
            tool_calls.append(page_tc)
            audits.extend(a_esc)
            return {
                "status": IncidentStatus.ESCALATED.value,
                "execution_result": page_result,
                "escalation_reason": reason,
                "tool_calls": tool_calls,
                "decisions": decisions,
                "failed_actions": [
                    {
                        "stage": "execution",
                        "action": action_name,
                        "arguments": action_args,
                        "error": tc.error,
                        "uncertain_mutation": True,
                    }
                ],
                "audit_log": audits,
            }

        decisions.append(
            AgentDecision(
                agent="execution",
                reasoning=f"First attempt at '{action_name}' failed: {tc.error}. Retrying once per policy.",
                decision="retry",
            )
        )
        retry_result, retry_tc, a2 = _execute_via_bundle(
            bundle,
            "execution",
            action_name,
            idempotency_key=f"{base_idem}:attempt-2",
            **action_args,
        )
        tool_calls.append(retry_tc)
        audits.extend(a2)

        if not retry_tc.success:
            decisions.append(
                AgentDecision(
                    agent="execution",
                    reasoning="Retry also failed. Escalating to human on-call per no-more-than-one-retry policy.",
                    decision="escalate",
                )
            )
            page_result, page_tc, a3 = _execute_via_bundle(
                bundle,
                "execution",
                "page_oncall",
                idempotency_key=f"{base_idem}:escalate",
                service=service,
                severity=severity,
                summary=f"Automated remediation '{action_name}' failed twice: {retry_tc.error}",
            )
            tool_calls.append(page_tc)
            audits.extend(a3)
            return {
                "status": IncidentStatus.ESCALATED.value,
                "execution_result": page_result,
                "escalation_reason": f"Tool '{action_name}' failed twice ({retry_tc.error}).",
                "tool_calls": tool_calls,
                "decisions": decisions,
                "retry_count": state.get("retry_count", 0) + 1,
                "failed_actions": [
                    {"stage": "execution", "action": action_name, "arguments": action_args, "error": retry_tc.error}
                ],
                "audit_log": audits,
            }

        result = retry_result
        decisions.append(
            AgentDecision(agent="execution", reasoning="Retry succeeded.", decision="proceed to verification")
        )
    else:
        decisions.append(
            AgentDecision(
                agent="execution",
                reasoning=f"Executed '{action_name}' successfully.",
                decision="proceed to verification",
            )
        )

    return {
        "status": IncidentStatus.EXECUTING.value,
        "execution_result": result,
        "tool_calls": tool_calls,
        "decisions": decisions,
        "retry_count": state.get("retry_count", 0) + (1 if len(tool_calls) > 1 else 0),
        "audit_log": audits,
    }


# ---------------------------------------------------------------------
# 6. Verification Agent
# ---------------------------------------------------------------------

def verification_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    max_remediation_loops: int = MAX_REMEDIATION_LOOPS,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    configurable = (config or {}).get("configurable") or {}
    loop_limit = int(configurable.get("max_remediation_loops", max_remediation_loops))
    chosen_action = state.get("chosen_action") or {}

    if state.get("status") == IncidentStatus.ESCALATED.value or chosen_action.get("action") == "page_oncall":
        return {
            "status": IncidentStatus.ESCALATED.value,
            "escalation_reason": state.get("escalation_reason") or "Escalated to human on-call engineer.",
        }

    alert = state["alert"]
    threshold = float(alert["threshold"])
    comparison = "gte" if alert.get("metric") == "service_up" else "lte"
    audits: list[dict[str, Any]] = []

    if verify_slo is not _default_verify_slo:
        result, tc = _record_tool_call(
            verify_slo,
            service=alert["service"],
            metric=alert["metric"],
            threshold=threshold,
        )
    else:
        bundle = resolve_adapter_bundle(config, adapter_bundle)
        if bundle.mode == "integration":
            settle_s = min(
                15.0,
                max(0.0, float(configurable.get("verification_settle_seconds", os.environ.get("VERIFICATION_SETTLE_SECONDS", "0")))),
            )
            if settle_s > 0.0:
                time.sleep(settle_s)
        result, tc, audits = _execute_via_bundle(
            bundle,
            "verification",
            "verify_slo",
            service=alert["service"],
            metric=alert["metric"],
            threshold=threshold,
            comparison=comparison,
        )

    actual_value = result.get("value") if isinstance(result, dict) else None
    tool_claimed_within_slo = bool(isinstance(result, dict) and result.get("within_slo"))
    metric_within_slo = (
        actual_value is not None
        and is_within_slo(float(actual_value), threshold, comparison=comparison)
    )
    resolved = bool(tc.success and tool_claimed_within_slo and metric_within_slo)

    if resolved:
        decision = AgentDecision(
            agent="verification",
            reasoning=(
                f"Post-remediation metric {alert['metric']}={actual_value} is within SLO "
                f"threshold {threshold}."
            ),
            decision="resolved",
        )
        return {
            "status": IncidentStatus.RESOLVED.value,
            "verification_result": result,
            "remediation_loops": state.get("remediation_loops", 0) + 1,
            "tool_calls": [tc],
            "decisions": [decision],
            "audit_log": audits,
        }

    next_loop = state.get("remediation_loops", 0) + 1
    failed_entry = {
        "stage": "verification",
        "action": chosen_action.get("action"),
        "arguments": chosen_action.get("arguments"),
        "observed_value": actual_value,
        "threshold": threshold,
    }

    if next_loop >= loop_limit:
        reason = (
            f"Verification failed after {next_loop} remediation loop(s): "
            f"{alert['metric']}={actual_value} breaches threshold {threshold}."
        )
        bundle = resolve_adapter_bundle(config, adapter_bundle)
        _, page_tc, page_audits = _execute_via_bundle(
            bundle,
            "execution",
            "page_oncall",
            idempotency_key=f"{alert['alert_id']}:verify-exhausted:{next_loop}",
            service=alert["service"],
            severity=alert["severity"],
            summary=reason,
        )
        audits.extend(page_audits)
        decision = AgentDecision(
            agent="verification",
            reasoning=f"{reason} Retry limit ({loop_limit}) reached; escalating to human on-call.",
            decision="not resolved — retry limit reached, escalating",
        )
        return {
            "status": IncidentStatus.ESCALATED.value,
            "verification_result": result,
            "remediation_loops": next_loop,
            "escalation_reason": reason,
            "tool_calls": [tc, page_tc],
            "decisions": [decision],
            "failed_actions": [failed_entry],
            "audit_log": audits,
        }

    decision = AgentDecision(
        agent="verification",
        reasoning=(
            f"Post-remediation metric {alert['metric']}={actual_value} breaches SLO threshold {threshold} "
            f"(loop {next_loop}/{loop_limit}). Routing back for reinvestigation."
        ),
        decision="not resolved — reinvestigating",
    )
    memory_note = (
        f"[{alert['service']}] verification failed after {chosen_action.get('action')}: "
        f"{alert['metric']}={actual_value} > {threshold}"
    )
    return {
        "status": IncidentStatus.REINVESTIGATING.value,
        "verification_result": result,
        "remediation_loops": next_loop,
        "tool_calls": [tc],
        "decisions": [decision],
        "memory": [memory_note],
        "failed_actions": [failed_entry],
        "audit_log": audits,
    }


# ---------------------------------------------------------------------
# 9. Post-Incident Reporting Agent
# ---------------------------------------------------------------------

def report_agent(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    llm_client: Optional[BaseLLMClient] = None,
    memory_store: Optional[IncidentMemoryStore] = None,
) -> dict[str, Any]:
    llm = resolve_llm(config, llm_client)
    alert = state["alert"]
    diagnosis = state.get("diagnosis") or {}
    final_status = state.get("status", "unknown")

    duration_ms: Optional[float] = None
    started_raw = state.get("started_at")
    if started_raw:
        try:
            started_dt = datetime.fromisoformat(str(started_raw))
            if started_dt.tzinfo is None:
                started_dt = started_dt.replace(tzinfo=timezone.utc)
            duration_ms = max(0.0, (datetime.now(timezone.utc) - started_dt).total_seconds() * 1000.0)
        except Exception:
            duration_ms = None

    lessons: list[str] = []
    category = diagnosis.get("category") or "unknown"
    if final_status == IncidentStatus.ESCALATED.value:
        lessons.append("Review escalation triggers and add automated runbook coverage where safe.")
    if state.get("failed_actions"):
        lessons.append("Investigate why initial remediation failed execution or SLO verification.")
    if category == "oom":
        lessons.append("Tune memory requests/limits and HPA thresholds to prevent recurring OOMKilled events.")
    elif category == "dependency":
        lessons.append("Add circuit breakers and connection-pool saturation alerts for upstream dependencies.")

    llm_meta = llm.get_metadata() if hasattr(llm, "get_metadata") else {"provider": "unknown", "model": "unknown", "is_mock": False, "usage": {}}
    trajectory_summary = {
        "alert": alert,
        "diagnosis": diagnosis or None,
        "hypotheses": state.get("hypotheses", []),
        "chosen_action": state.get("chosen_action"),
        "remediation_plan": state.get("remediation_plan"),
        "reflection_result": state.get("reflection_result"),
        "policy_decision": state.get("policy_decision"),
        "approval_history": state.get("approval_history", []),
        "execution_result": state.get("execution_result"),
        "verification_result": state.get("verification_result"),
        "decisions": [d.decision for d in state.get("decisions", [])],
        "tool_call_count": len(state.get("tool_calls", [])),
        "retry_count": state.get("retry_count", 0),
        "remediation_loops": state.get("remediation_loops", 0),
        "escalation_reason": state.get("escalation_reason"),
        "parent_incident_id": state.get("parent_incident_id"),
        "correlation_group_id": state.get("correlation_group_id"),
        "correlation_reason": state.get("correlation_reason"),
        "failed_actions": state.get("failed_actions", []),
        "audit_event_count": len(state.get("audit_log", [])),
        "recovery_duration_ms": duration_ms,
        "lessons_learned": lessons,
        "llm": {
            "provider": llm_meta.get("provider"),
            "model": llm_meta.get("model"),
            "is_mock": llm_meta.get("is_mock"),
        },
        "llm_usage": state.get("llm_usage") or llm_meta.get("usage"),
        "final_status": final_status,
    }
    if state.get("is_duplicate") or final_status == IncidentStatus.CORRELATED.value:
        report = (
            f"# Incident Report — {alert['alert_id']}\n\n"
            f"**Service:** {alert['service']}  \n"
            f"**Triggering metric:** {alert['metric']} = {alert['value']} (threshold {alert['threshold']})  \n"
            f"**Status:** {final_status}  \n"
            f"**Correlation / Duplicate Info:** {state.get('correlation_reason') or state.get('escalation_reason') or 'Skipped redundant remediation.'}\n"
        )
    else:
        report = llm.synthesize_report(trajectory_summary)

    store = resolve_memory_store(config, memory_store)
    if store is not None and not state.get("is_duplicate"):
        store.record_incident(
            HistoricalIncidentRecord(
                incident_id=str(alert["alert_id"]),
                service=str(alert["service"]),
                metric=str(alert["metric"]),
                root_cause=str(diagnosis.get("hypothesis") or state.get("escalation_reason") or "Unknown"),
                category=str(category),
                actions_taken=[d.decision for d in state.get("decisions", [])],
                outcome=final_status,
                lessons_learned="; ".join(lessons),
            )
        )

    return {
        "incident_report_data": trajectory_summary,
        "final_report": report,
    }
