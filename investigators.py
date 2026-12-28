"""
investigators.py
----------------
Agent 3: Five specialized Investigation Agents designed for concurrent
LangGraph `Send(...)` execution and dynamic conditional investigation loops.

CRITICAL CONCURRENCY INVARIANT:
Parallel investigator nodes execute in the same LangGraph superstep and MUST
only emit reducer-backed keys (`investigation_findings`, `tool_calls`,
`decisions`, `audit_log`, `memory`). They never overwrite scalar keys like
`status`.
"""

from __future__ import annotations

from typing import Any, Optional

from langchain_core.runnables import RunnableConfig

from adapters.registry import AdapterBundle, create_adapter_bundle
from memory import IncidentMemoryStore
from state import AgentDecision, IncidentState, ToolCall
from tools import get_current_simulation_context

INVESTIGATOR_NODES: tuple[str, ...] = (
    "log_investigator",
    "metrics_investigator",
    "dependency_investigator",
    "deployment_investigator",
    "historical_investigator",
)


def _resolve_bundle(
    config: Optional[RunnableConfig] = None,
    default_bundle: Optional[AdapterBundle] = None,
) -> AdapterBundle:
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


def _resolve_memory_store(
    config: Optional[RunnableConfig] = None,
    default_store: Optional[IncidentMemoryStore] = None,
) -> IncidentMemoryStore:
    if config:
        configurable = config.get("configurable") or {}
        if configurable.get("memory_store") is not None:
            return configurable["memory_store"]
    if default_store is not None:
        return default_store
    return IncidentMemoryStore()


def _call_tool(
    bundle: AdapterBundle,
    tool_name: str,
    **kwargs: Any,
) -> tuple[dict[str, Any], ToolCall, list[dict[str, Any]]]:
    prior_len = len(bundle.runtime.audit_log)
    res = bundle.execute(agent_role="diagnosis", tool_name=tool_name, arguments=kwargs)
    with bundle.runtime.lock:
        new_audits = [rec.model_dump() for rec in bundle.runtime.audit_log[prior_len:]]
    payload = dict(res.data) if res.data else {"error": res.error, "mode": res.mode}
    tc = ToolCall(
        tool_name=tool_name,
        arguments=kwargs,
        result=payload,
        success=res.success,
        latency_ms=res.latency_ms,
        error=res.error,
    )
    return payload, tc, new_audits


def log_investigator(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    bundle = _resolve_bundle(config, adapter_bundle)
    service = state["alert"]["service"]
    logs_res, tc1, a1 = _call_tool(bundle, "query_logs", service=service, minutes=15)
    tool_calls = [tc1]
    audits = list(a1)

    error_lines = logs_res.get("error_lines", []) if tc1.success else []
    pod_logs: list[str] = []
    # Only pull container logs if error signatures were found or query_logs had no lines.
    if tc1.success and not error_lines:
        pod_res, tc2, a2 = _call_tool(bundle, "get_pod_logs", service=service, tail_lines=30)
        tool_calls.append(tc2)
        audits.extend(a2)
        if tc2.success:
            pod_logs = pod_res.get("logs", [])

    finding = {
        "success": tc1.success,
        "error_lines": error_lines,
        "pod_logs": pod_logs,
        "signature_count": len(error_lines),
        "evidence_source": logs_res.get("evidence_source") or logs_res.get("source"),
        "query": logs_res.get("query"),
        "observed_at": logs_res.get("observed_at"),
        "raw": logs_res if tc1.success else None,
    }
    decision = AgentDecision(
        agent="log_investigator",
        reasoning=f"Collected {len(error_lines)} error signature(s) for {service}.",
        decision=f"logs_checked (errors={len(error_lines)})",
    )
    return {
        "investigation_findings": {"logs": finding},
        "tool_calls": tool_calls,
        "decisions": [decision],
        "audit_log": audits,
    }


def metrics_investigator(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    bundle = _resolve_bundle(config, adapter_bundle)
    alert = state["alert"]
    service = alert["service"]
    metric = alert["metric"]

    met_res, tc1, a1 = _call_tool(bundle, "get_metrics", service=service, metric=metric)
    tool_calls = [tc1]
    audits = list(a1)

    annotations: list[dict[str, Any]] = []
    if str(alert.get("severity", "")).lower() in ("high", "critical"):
        ann_res, tc2, a2 = _call_tool(bundle, "get_dashboard_annotations", service=service, minutes=60)
        tool_calls.append(tc2)
        audits.extend(a2)
        if tc2.success:
            annotations = ann_res.get("annotations", [])

    current_val = met_res.get("current_value") if tc1.success else None
    threshold = float(alert["threshold"])
    breaching = current_val is not None and float(current_val) > threshold
    finding = {
        "success": tc1.success,
        "metric": metric,
        "current_value": current_val,
        "threshold": threshold,
        "breaching": breaching,
        "trend": met_res.get("trend") if tc1.success else "unknown",
        "annotations": annotations,
        "evidence_source": met_res.get("evidence_source") or met_res.get("source"),
        "query": met_res.get("query"),
        "observed_at": met_res.get("observed_at"),
        "raw": met_res if tc1.success else None,
    }
    decision = AgentDecision(
        agent="metrics_investigator",
        reasoning=f"Observed {metric}={current_val} vs threshold {threshold} (breaching={breaching}).",
        decision=f"metrics_checked (breaching={breaching})",
    )
    return {
        "investigation_findings": {"metrics": finding},
        "tool_calls": tool_calls,
        "decisions": [decision],
        "audit_log": audits,
    }


_DEMO_DOWNSTREAM_GRAPH: dict[str, tuple[str, ...]] = {
    "api-gateway": ("order-service", "inventory-service"),
    "order-service": ("inventory-service", "payment-service"),
    "payment-service": (),
    "inventory-service": (),
}


def get_transitive_downstream_services(service: str) -> list[str]:
    """Return transitive downstream dependencies in BFS order (direct hops first)."""
    visited: list[str] = []
    seen = {service}
    queue = list(_DEMO_DOWNSTREAM_GRAPH.get(service, ()))
    while queue:
        nxt = queue.pop(0)
        if nxt in seen:
            continue
        seen.add(nxt)
        visited.append(nxt)
        for child in _DEMO_DOWNSTREAM_GRAPH.get(nxt, ()):
            if child not in seen:
                queue.append(child)
    return visited


def service_dependency_depth(service: str) -> int:
    """Return longest hop distance to a leaf dependency (leaf=0, upstream callers > 0)."""
    children = _DEMO_DOWNSTREAM_GRAPH.get(service, ())
    if not children:
        return 0
    return 1 + max(service_dependency_depth(c) for c in children)


def dependency_investigator(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    bundle = _resolve_bundle(config, adapter_bundle)
    alert = state["alert"]
    service = alert["service"]

    dep_res, tc1, a1 = _call_tool(bundle, "check_dependency_health", service=service)
    tool_calls = [tc1]
    audits = list(a1)

    deps = dict(dep_res.get("dependencies", {}) if tc1.success else {})
    degraded = [k for k, v in deps.items() if v != "healthy"]
    traces: list[dict[str, Any]] = []
    if tc1.success and (degraded or "latency" in str(alert.get("metric", ""))):
        tr_res, tc2, a2 = _call_tool(bundle, "query_traces", service=service, minutes=15)
        tool_calls.append(tc2)
        audits.extend(a2)
        if tc2.success:
            traces = tr_res.get("traces", [])

    demo_health: Optional[dict[str, Any]] = None
    active_faults: list[str] = []
    downstream_faults: dict[str, list[str]] = {}
    downstream_telemetry: dict[str, dict[str, Any]] = {}
    dependency_chain: list[str] = [service]
    root_cause_candidate_service: Optional[str] = None

    configured_urls = bundle.demo_platform.service_urls or {}
    downstream_targets = get_transitive_downstream_services(service)
    if service in configured_urls:
        svc_res, tc_demo, a_demo = _call_tool(bundle, "inspect_demo_service", service=service)
        tool_calls.append(tc_demo)
        audits.extend(a_demo)
        if tc_demo.success:
            demo_health = svc_res
            active_faults = list(svc_res.get("active_faults") or [])

        # Traverse transitive downstream dependencies to trace cascading faults to their root service.
        for downstream in downstream_targets:
            if downstream not in configured_urls:
                continue
            ds_res, tc_ds, a_ds = _call_tool(bundle, "inspect_demo_service", service=downstream)
            tool_calls.append(tc_ds)
            audits.extend(a_ds)
            if tc_ds.success:
                ds_status = str((ds_res.get("health") or {}).get("status", "ok"))
                ds_faults = list(ds_res.get("active_faults") or [])
                ds_telem = ds_res.get("telemetry") or {}
                deps[downstream] = ds_status
                downstream_telemetry[downstream] = {
                    "status": ds_status,
                    "active_faults": ds_faults,
                    "p99_latency_ms": ds_telem.get("p99_latency_ms"),
                    "error_rate_pct": ds_telem.get("error_rate_pct"),
                    "observed_at": ds_res.get("observed_at"),
                }
                if ds_faults:
                    downstream_faults[downstream] = ds_faults
                    if root_cause_candidate_service is None:
                        root_cause_candidate_service = downstream
                if ds_status != "ok" and downstream not in degraded:
                    degraded.append(downstream)
                dependency_chain.append(downstream)
            else:
                deps[downstream] = "unreachable"
                if downstream not in degraded:
                    degraded.append(downstream)
                if root_cause_candidate_service is None:
                    root_cause_candidate_service = downstream
                dependency_chain.append(downstream)

    raw_payload: dict[str, Any] = dict(dep_res) if tc1.success else {}
    if demo_health is not None:
        raw_payload["service_health"] = demo_health.get("health")
        raw_payload["active_faults"] = active_faults
        raw_payload["downstream_faults"] = downstream_faults
        raw_payload["downstream_telemetry"] = downstream_telemetry
        raw_payload["dependency_chain"] = dependency_chain
        raw_payload["root_cause_candidate_service"] = root_cause_candidate_service
        raw_payload["demo_telemetry"] = demo_health.get("telemetry")
        raw_payload["evidence_source"] = demo_health.get("evidence_source")
        raw_payload["observed_at"] = demo_health.get("observed_at")

    finding = {
        "success": tc1.success or (demo_health is not None),
        "dependencies": deps,
        "degraded": degraded,
        "traces": traces,
        "active_faults": active_faults,
        "downstream_faults": downstream_faults,
        "downstream_telemetry": downstream_telemetry,
        "dependency_chain": dependency_chain,
        "root_cause_candidate_service": root_cause_candidate_service,
        "service_health": demo_health.get("health") if demo_health else None,
        "raw": raw_payload if (tc1.success or demo_health is not None) else None,
    }
    decision = AgentDecision(
        agent="dependency_investigator",
        reasoning=f"Checked dependencies/health for {service}; degraded={degraded}, active_faults={active_faults}.",
        decision=f"dependencies_checked (degraded={degraded}, active_faults={active_faults})",
    )
    return {
        "investigation_findings": {"dependencies": finding},
        "tool_calls": tool_calls,
        "decisions": [decision],
        "audit_log": audits,
    }


def deployment_investigator(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    adapter_bundle: Optional[AdapterBundle] = None,
) -> dict[str, Any]:
    bundle = _resolve_bundle(config, adapter_bundle)
    service = state["alert"]["service"]

    dep_hist, tc1, a1 = _call_tool(bundle, "get_recent_deployments", service=service, hours=24)
    pods_res, tc2, a2 = _call_tool(bundle, "inspect_pods", service=service)
    tool_calls = [tc1, tc2]
    audits = list(a1) + list(a2)

    recent = dep_hist.get("recent_deployments", []) if tc1.success else []
    pods = pods_res.get("pods", []) if tc2.success else []
    recent_within_2h = [d for d in recent if float(d.get("deployed_hours_ago", 999)) <= 2.0]
    finding = {
        "success": tc1.success or tc2.success,
        "recent_deployments": recent,
        "recent_within_2h": recent_within_2h,
        "pods": pods,
    }
    decision = AgentDecision(
        agent="deployment_investigator",
        reasoning=f"Found {len(recent_within_2h)} recent deployment(s) (<2h) and {len(pods)} pod(s).",
        decision=f"deployments_checked (recent={len(recent_within_2h)})",
    )
    return {
        "investigation_findings": {"deployments": finding},
        "tool_calls": tool_calls,
        "decisions": [decision],
        "audit_log": audits,
    }


def historical_investigator(
    state: IncidentState,
    config: Optional[RunnableConfig] = None,
    *,
    memory_store: Optional[IncidentMemoryStore] = None,
) -> dict[str, Any]:
    store = _resolve_memory_store(config, memory_store)
    alert = state["alert"]
    service = alert["service"]
    metric = alert["metric"]

    similar = store.search_similar_incidents(service=service, metric=metric, max_age_days=90, limit=5)
    runbooks = store.search_runbooks(service=service, keywords=[metric], limit=3)

    finding = {
        "success": True,
        "similar_incidents": similar["matches"],
        "stale_filtered_count": similar["stale_filtered_count"],
        "runbooks": runbooks,
    }
    decision = AgentDecision(
        agent="historical_investigator",
        reasoning=(
            f"Retrieved {len(similar['matches'])} non-stale historical incident(s) "
            f"(filtered {similar['stale_filtered_count']} stale) and {len(runbooks)} runbook(s)."
        ),
        decision=f"history_checked (matches={len(similar['matches'])}, runbooks={len(runbooks)})",
    )
    notes = [
        f"[history] {len(similar['matches'])} similar past incident(s), {len(runbooks)} runbook(s) for {service}"
    ]
    return {
        "investigation_findings": {"historical": finding},
        "decisions": [decision],
        "memory": notes,
    }
