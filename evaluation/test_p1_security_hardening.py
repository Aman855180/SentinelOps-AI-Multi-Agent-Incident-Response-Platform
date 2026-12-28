"""
evaluation/test_p1_security_hardening.py
--------------------------------------
Verification tests for the three pre-P2 security and reliability gates:
1. Approval security (context binding, single-use anti-replay, approver auth,
   expiry, and rejection isolation).
2. Timeout safety (cooperative cancellation before commit, non-blocking
   teardown, uncertain-mutation quarantine, and OS process termination).
3. Integration honesty (authenticated requests only when configured, zero
   SimulationContext fallback).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agents
from adapters import create_adapter_bundle, run_process_isolated
from app import SAMPLE_ALERTS
from graph import build_graph, resume_with_approval
from llm_client import MockLLMClient
from policy import (
    ApprovalRecord,
    PolicyConfig,
    build_approval_ticket,
    evaluate_action_policy,
)
from schemas import DecisionOutput
from state import IncidentStatus, new_incident_state
from tools import create_simulation_context, get_current_simulation_context


def _fast_sim(alert: dict, **kwargs):
    return create_simulation_context(alert=alert, simulate_latency=False, **kwargs)


def _hang_and_write(flag_path_str: str) -> dict:
    time.sleep(2.0)
    Path(flag_path_str).write_text("mutated", encoding="utf-8")
    return {"ok": True}


# ---------------------------------------------------------------------
# 1. Approval Security
# ---------------------------------------------------------------------

def _make_bound_state(alert: dict, thread_id: str, action: str, args: dict, approver: str = "oncall-alice"):
    state = new_incident_state(alert, thread_id=thread_id)
    ticket = build_approval_ticket(
        incident_id=alert["alert_id"],
        thread_id=thread_id,
        service=alert["service"],
        action=action,
        arguments=args,
        remediation_loop=0,
        risk_level="high",
        reasons=["High-risk action"],
    )
    record = ApprovalRecord(
        approval_id=ticket.approval_id,
        incident_id=ticket.incident_id,
        thread_id=ticket.thread_id,
        service=ticket.service,
        action=ticket.action,
        arguments=ticket.arguments,
        remediation_loop=ticket.remediation_loop,
        action_digest=ticket.action_digest,
        approved=True,
        approver=approver,
        reason="LGTM",
    )
    state["pending_approval"] = ticket.model_dump()
    state["approval_decision"] = "approved"
    state["approval_history"] = [record.model_dump()]
    return state, ticket


def test_approval_cannot_be_reused_across_incidents_threads_services_or_arguments():
    alert = dict(SAMPLE_ALERTS["payments"])
    args = {"service": "payments-worker", "replicas": 10}
    state, ticket = _make_bound_state(alert, "thread-1", "scale_service", args)
    proposed = {"action": "scale_service", "arguments": args, "confidence": 0.9}

    # Baseline valid approval passes once.
    ok = evaluate_action_policy(proposed, state, PolicyConfig(), thread_id="thread-1")
    assert ok.verdict == "allow" and ok.allowed is True and ok.approval_id == ticket.approval_id

    # Cross-thread reuse fails.
    bad_thread = evaluate_action_policy(proposed, state, PolicyConfig(), thread_id="thread-OTHER")
    assert bad_thread.verdict == "deny" and "approval_binding_mismatch" in bad_thread.violated_rules

    # Cross-incident reuse fails.
    other_alert = {**alert, "alert_id": "ALT-OTHER"}
    state_other_inc = {**state, "alert": other_alert}
    bad_inc = evaluate_action_policy(proposed, state_other_inc, PolicyConfig(), thread_id="thread-1")
    assert bad_inc.verdict == "deny" and "approval_binding_mismatch" in bad_inc.violated_rules

    # Modified action/arguments fail.
    tampered_action = {"action": "scale_service", "arguments": {"service": "payments-worker", "replicas": 16}, "confidence": 0.9}
    bad_args = evaluate_action_policy(tampered_action, state, PolicyConfig(), thread_id="thread-1")
    assert bad_args.verdict == "deny" and "approval_binding_mismatch" in bad_args.violated_rules

    # Cross-service reuse fails.
    other_svc_alert = {**alert, "service": "checkout-api"}
    state_other_svc = {**state, "alert": other_svc_alert}
    bad_svc = evaluate_action_policy(
        {"action": "scale_service", "arguments": {"service": "checkout-api", "replicas": 10}, "confidence": 0.9},
        state_other_svc,
        PolicyConfig(),
        thread_id="thread-1",
    )
    assert bad_svc.verdict == "deny" and "approval_binding_mismatch" in bad_svc.violated_rules


def test_approval_is_single_use_and_enforces_approver_and_expiry():
    alert = dict(SAMPLE_ALERTS["payments"])
    args = {"service": "payments-worker", "replicas": 10}
    state, ticket = _make_bound_state(alert, "thread-replay", "scale_service", args)
    proposed = {"action": "scale_service", "arguments": args, "confidence": 0.9}

    # Replay after consumption fails.
    consumed_state = {**state, "consumed_approval_ids": [ticket.approval_id]}
    replay = evaluate_action_policy(proposed, consumed_state, PolicyConfig(), thread_id="thread-replay")
    assert replay.verdict == "deny" and "approval_replay_detected" in replay.violated_rules

    # Unauthorized user fails.
    unauth = evaluate_action_policy(
        proposed,
        state,
        PolicyConfig(authorized_approvers={"oncall-bob"}),
        thread_id="thread-replay",
    )
    assert unauth.verdict == "deny" and "unauthorized_approver" in unauth.violated_rules

    # Automated/LLM approver identity fails.
    llm_state, _ = _make_bound_state(alert, "thread-llm", "scale_service", args, approver="llm")
    bad_actor = evaluate_action_policy(proposed, llm_state, PolicyConfig(), thread_id="thread-llm")
    assert bad_actor.verdict == "deny" and "unauthorized_approver" in bad_actor.violated_rules

    # Expired approval fails.
    expired_ticket = dict(state["pending_approval"])
    expired_ticket["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    expired_state = {**state, "pending_approval": expired_ticket}
    exp = evaluate_action_policy(proposed, expired_state, PolicyConfig(), thread_id="thread-replay")
    assert exp.verdict == "deny" and "approval_expired" in exp.violated_rules


def test_execution_agent_defense_in_depth_blocks_rejected_approval():
    alert = dict(SAMPLE_ALERTS["payments"])
    sim = _fast_sim(alert)
    bundle = create_adapter_bundle(mode="simulation", sim_context=sim, run_id="reject-did")
    state = new_incident_state(alert, thread_id="reject-did")
    state["approval_decision"] = "rejected"
    state["chosen_action"] = {"action": "scale_service", "arguments": {"service": "payments-worker", "replicas": 4}}
    state["policy_decision"] = {"allowed": True, "requires_approval": False}

    update = agents.execution_agent(state, config={"configurable": {"adapter_bundle": bundle}})
    assert update["status"] == IncidentStatus.ESCALATED.value
    assert all(tc.tool_name != "scale_service" for tc in update["tool_calls"])
    assert any(tc.tool_name == "page_oncall" for tc in update["tool_calls"])


def test_resume_with_approval_rejects_disallowed_approver_identity():
    alert = dict(SAMPLE_ALERTS["payments"])

    class _LargeScaleLLM(MockLLMClient):
        def decide_action(self, diagnosis, severity, service="unknown", previous_attempts=None):
            return DecisionOutput(
                action="scale_service",
                arguments={"service": service, "replicas": 10},
                reasoning="Scale out.",
                confidence=0.85,
            ).model_dump() | {"validation_failed": False}

    app = build_graph(llm_client=_LargeScaleLLM(), policy_config=PolicyConfig(authorized_approvers={"oncall-alice"}))
    app.invoke(new_incident_state(alert), config={"configurable": {"thread_id": "t-auth", "sim_context": _fast_sim(alert)}})

    with pytest.raises(ValueError, match="authorized_approvers"):
        resume_with_approval(app, "t-auth", approved=True, approver="random-user")


# ---------------------------------------------------------------------
# 2. Timeout Safety
# ---------------------------------------------------------------------

def test_cooperative_mutating_timeout_aborts_before_modifying_simulation_state():
    alert = dict(SAMPLE_ALERTS["payments"])  # initial memory_usage_pct = 98.5
    # Simulate latency longer than adapter timeout (0.05s) on scale_service.
    sim = create_simulation_context(alert=alert, simulate_latency=True, failure_injection={})
    bundle = create_adapter_bundle(mode="simulation", sim_context=sim, timeout_s=0.05, run_id="coop-to")

    # Force a deterministic 300ms sleep inside scale_service via a wrapper around maybe_sleep.
    orig_sleep = sim.maybe_sleep
    sim.maybe_sleep = lambda min_ms=40, max_ms=220, cancel_event=None: orig_sleep(300, 350, cancel_event=cancel_event)

    t0 = time.perf_counter()
    res = bundle.execute("execution", "scale_service", {"service": "payments-worker", "replicas": 4})
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.25
    assert res.success is False
    assert res.timed_out is True
    assert res.cancellation_guaranteed is True
    assert res.uncertain_mutation is False
    # Wait past original sleep duration to verify no background mutation occurred.
    time.sleep(0.35)
    assert sim.get_metric_value("payments-worker", "memory_usage_pct") == 98.5


def test_non_cooperative_mutating_timeout_returns_promptly_and_quarantines():
    alert = dict(SAMPLE_ALERTS["payments"])
    sim = _fast_sim(alert)
    bundle = create_adapter_bundle(mode="simulation", sim_context=sim, timeout_s=0.05, run_id="noncoop-to")
    bg_completed = []

    def uncooperative_scale(params, ctx, deadline=None):
        time.sleep(0.25)  # Ignores deadline/cancel_event
        bg_completed.append(True)
        return {"service": params.service, "success": True}

    spec = bundle.specs["scale_service"]
    bundle.specs["scale_service"] = type(spec)(
        name=spec.name,
        adapter_name=spec.adapter_name,
        input_model=spec.input_model,
        handler=uncooperative_scale,
        mutating=True,
        timeout_s=0.05,
    )

    t0 = time.perf_counter()
    res = bundle.execute("execution", "scale_service", {"service": "payments-worker", "replicas": 4})
    elapsed = time.perf_counter() - t0

    # Must NOT block on ThreadPoolExecutor shutdown(wait=True).
    assert elapsed < 0.15
    assert res.success is False
    assert res.timed_out is True
    assert res.cancellation_guaranteed is False
    assert res.uncertain_mutation is True
    assert "payments-worker:scale_service" in bundle.runtime.quarantined_targets

    # Subsequent automatic retry must be blocked by quarantine.
    retry_res = bundle.execute("execution", "scale_service", {"service": "payments-worker", "replicas": 4})
    assert retry_res.success is False
    assert "quarantined" in (retry_res.error or "").lower()


def test_execution_agent_escalates_instead_of_retrying_uncertain_mutation():
    alert = dict(SAMPLE_ALERTS["payments"])
    sim = _fast_sim(alert)
    bundle = create_adapter_bundle(mode="simulation", sim_context=sim, timeout_s=0.05, run_id="exec-quar")

    def uncooperative_scale(params, ctx, deadline=None):
        time.sleep(0.2)
        return {"service": params.service, "success": True}

    spec = bundle.specs["scale_service"]
    bundle.specs["scale_service"] = type(spec)(
        name=spec.name,
        adapter_name=spec.adapter_name,
        input_model=spec.input_model,
        handler=uncooperative_scale,
        mutating=True,
        timeout_s=0.05,
    )

    state = new_incident_state(alert, thread_id="exec-quar")
    state["chosen_action"] = {"action": "scale_service", "arguments": {"service": "payments-worker", "replicas": 4}}
    state["policy_decision"] = {"allowed": True, "requires_approval": False}

    update = agents.execution_agent(state, config={"configurable": {"adapter_bundle": bundle}})
    assert update["status"] == IncidentStatus.ESCALATED.value
    scale_calls = [tc for tc in update["tool_calls"] if tc.tool_name == "scale_service"]
    assert len(scale_calls) == 1  # Never retried blindly!
    assert any(tc.tool_name == "page_oncall" for tc in update["tool_calls"])


def test_process_isolated_timeout_terminates_os_process_before_side_effect(tmp_path):
    flag_file = tmp_path / "should_not_exist.txt"
    data, timed_out, err, _, cancel_guaranteed = run_process_isolated(
        _hang_and_write,
        str(flag_file),
        timeout_s=0.2,
    )
    assert data is None
    assert timed_out is True
    assert cancel_guaranteed is True
    assert "terminated" in (err or "").lower()
    time.sleep(0.4)
    assert not flag_file.exists()


# ---------------------------------------------------------------------
# 3. Integration Honesty
# ---------------------------------------------------------------------

def test_integration_mode_sends_auth_headers_and_never_uses_simulation_context():
    bundle = create_adapter_bundle(
        mode="integration",
        prometheus_url="https://prom.internal:9090",
        prometheus_token="prom-secret-token",
        grafana_url="https://grafana.internal",
        grafana_token=None,  # Missing required Grafana token
        require_auth=True,
        run_id="int-honest",
    )
    assert bundle.sim_context is None

    # Grafana must fail without api_token.
    graf_res = bundle.execute("diagnosis", "get_dashboard_annotations", {"service": "checkout-api"})
    assert graf_res.success is False
    assert "GRAFANA_API_TOKEN" in (graf_res.error or "")

    # verify_slo in integration mode must fail if threshold is omitted (no simulation fallback).
    no_thresh = bundle.execute("verification", "verify_slo", {"service": "checkout-api", "metric": "p99_latency_ms"})
    assert no_thresh.success is False
    assert "explicit numeric threshold" in (no_thresh.error or "")

    # Prometheus sends Bearer auth header and reports threshold=None (not simulated threshold).
    captured_headers = {}

    def fake_get(url, headers=None, timeout_s=5.0):
        captured_headers.update(headers or {})
        return {"status": "success", "data": {"result": [{"value": [1700000000, "120.5"]}]}}

    with patch("adapters.observability.http_get_json", side_effect=fake_get):
        met = bundle.execute("diagnosis", "get_metrics", {"service": "checkout-api", "metric": "p99_latency_ms"})
        assert met.success is True
        assert met.mode == "integration"
        assert met.source == "prometheus"
        assert met.data["threshold"] is None
        assert captured_headers.get("Authorization") == "Bearer prom-secret-token"


def test_graph_in_integration_mode_never_binds_simulation_context():
    observed_ctx = []

    class _CheckCtxLLM(MockLLMClient):
        def diagnose(self, alert, logs, metrics, dependencies, previous_attempts=None, memory=None):
            observed_ctx.append(get_current_simulation_context())
            return super().diagnose(alert, logs, metrics, dependencies, previous_attempts, memory)

    app = build_graph(llm_client=_CheckCtxLLM(), adapter_mode="integration")
    final_state = app.invoke(
        new_incident_state(SAMPLE_ALERTS["unknown"]),
        config={"configurable": {"thread_id": "int-graph-1"}},
    )
    assert observed_ctx == [None]
    # Unconfigured integration mode fails tools loudly and escalates via low-confidence/unconfigured path.
    assert final_state["status"] == IncidentStatus.ESCALATED.value
    assert all(tc.success is False for tc in final_state["tool_calls"])
