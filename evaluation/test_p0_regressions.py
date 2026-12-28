"""
evaluation/test_p0_regressions.py
---------------------------------
Regression tests for all P0 fixes:
1. SLO verification threshold enforcement (cannot mark RESOLVED when breaching).
2. page_oncall escalation preservation (cannot turn ESCALATED into RESOLVED).
3. verification -> reinvestigation -> decision retry loop with strict limit.
4. Per-incident SimulationContext isolation (no global mutable _call_counts).
5. Clean LLM dependency injection (no module-level agents.llm).
6. Unified prompts.py + llm_client.py + Pydantic structured output validation.
7. Trajectory evaluator verification-integrity and loop-transition checks.
"""

from __future__ import annotations

from dataclasses import asdict
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agents
from app import SAMPLE_ALERTS
from evaluation.run_model_comparison import EXPECTED_STATUS, _json_validity, _run_once
from evaluation.trajectory_eval import score_trajectory
from graph import build_graph
from llm_client import BaseLLMClient, MockLLMClient, OpenAICompatibleClient
from schemas import DecisionOutput, DiagnosisOutput, MonitorOutput, TelemetryAlertModel
from state import IncidentStatus, new_incident_state
from tools import (
    SimulationContext,
    create_simulation_context,
    restart_service,
    simulation_context,
    verify_slo,
)


def _fast_sim(alert: dict, **kwargs) -> SimulationContext:
    return create_simulation_context(alert=alert, simulate_latency=False, **kwargs)


# ---------------------------------------------------------------------
# 1. SLO verification threshold enforcement
# ---------------------------------------------------------------------

def test_verify_slo_respects_threshold_and_never_fabricates_pass():
    alert = dict(SAMPLE_ALERTS["unknown"])  # notification-service, error_rate_pct=12.0, threshold=5.0
    ctx = _fast_sim(alert)
    with simulation_context(ctx):
        # Before any remediation, metric is still 12.0 > 5.0 -> MUST be False.
        res = verify_slo.invoke({"service": "notification-service", "metric": "error_rate_pct", "threshold": 5.0})
        assert res["value"] == 12.0
        assert res["within_slo"] is False

        # Even a value of 44.4 > 5.0 must strictly fail.
        ctx.service_metrics[("notification-service", "error_rate_pct")] = 44.4
        res_high = verify_slo.invoke({"service": "notification-service", "metric": "error_rate_pct", "threshold": 5.0})
        assert res_high["within_slo"] is False


def test_verification_agent_refuses_resolved_if_tool_lies_about_within_slo(monkeypatch):
    """Defense-in-depth: even if verify_slo returns within_slo=True, value > threshold MUST NOT resolve."""
    alert = dict(SAMPLE_ALERTS["unknown"])  # threshold = 5.0
    state = new_incident_state(alert)
    state["status"] = IncidentStatus.EXECUTING.value
    state["chosen_action"] = {"action": "restart_service", "arguments": {"service": "notification-service"}}

    fake_verify = MagicMock()
    fake_verify.name = "verify_slo"
    fake_verify.invoke.return_value = {
        "service": "notification-service",
        "metric": "error_rate_pct",
        "value": 44.4,
        "within_slo": True,  # deliberately dishonest tool payload
    }
    monkeypatch.setattr(agents, "verify_slo", fake_verify)

    ctx = _fast_sim(alert)
    with simulation_context(ctx):
        update = agents.verification_agent(state)

    assert update["status"] == IncidentStatus.REINVESTIGATING.value
    assert update["status"] != IncidentStatus.RESOLVED.value


# ---------------------------------------------------------------------
# 2. page_oncall escalation preservation
# ---------------------------------------------------------------------

@pytest.mark.parametrize("scenario_key", ["checkout", "transient"])
def test_page_oncall_scenarios_remain_escalated_and_skip_verify_slo(scenario_key):
    alert = dict(SAMPLE_ALERTS[scenario_key])
    app = build_graph(llm_client=MockLLMClient())
    final_state = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": f"test-{scenario_key}", "sim_context": _fast_sim(alert)}},
    )

    assert final_state["status"] == IncidentStatus.ESCALATED.value
    assert final_state["chosen_action"]["action"] == "page_oncall"
    assert final_state["verification_result"] is None
    assert all(tc.tool_name != "verify_slo" for tc in final_state["tool_calls"])


def test_verification_agent_preserves_escalated_state():
    alert = dict(SAMPLE_ALERTS["checkout"])
    state = new_incident_state(alert)
    state["status"] = IncidentStatus.ESCALATED.value
    state["chosen_action"] = {
        "action": "page_oncall",
        "arguments": {"service": "checkout-api", "severity": "high", "summary": "DB degraded"},
    }
    update = agents.verification_agent(state)
    assert update["status"] == IncidentStatus.ESCALATED.value


# ---------------------------------------------------------------------
# 3. Verification -> Reinvestigation -> Decision retry loop & strict limit
# ---------------------------------------------------------------------

class _RecoverOnSecondAttemptLLM(MockLLMClient):
    """Forces restart_service on loop 1 (fails SLO) and scale_service on loop 2 (recovers)."""

    def diagnose(self, alert, logs, metrics, dependencies, previous_attempts=None, memory=None):
        if previous_attempts:
            return DiagnosisOutput(
                hypothesis="OOM/capacity saturation after restart failed to clear backlog.",
                confidence=0.85,
                reasoning="Restart did not bring metric within SLO; scaling service needed.",
                evidence_refs=["prior_restart_failed_slo"],
                category="oom",
            ).model_dump() | {"validation_failed": False}
        return super().diagnose(alert, logs, metrics, dependencies, previous_attempts, memory)


def test_verification_reinvestigation_decision_loop_recovers_within_limit():
    alert = dict(SAMPLE_ALERTS["unknown"])  # notification-service, threshold 5.0

    # First remediation (restart_service) leaves error_rate_pct=18.0 (>5.0);
    # Second remediation (scale_service) drops error_rate_pct=2.1 (<=5.0).
    def hook(svc, metric, action_name, attempt_num):
        if action_name == "restart_service":
            return 18.0
        if action_name == "scale_service":
            return 2.1
        return None

    ctx = _fast_sim(alert, failure_injection={}, remediation_hook=hook)
    app = build_graph(llm_client=_RecoverOnSecondAttemptLLM(), max_remediation_loops=2)
    final_state = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "loop-recover", "sim_context": ctx}},
    )

    assert final_state["status"] == IncidentStatus.RESOLVED.value
    assert final_state["remediation_loops"] == 2
    assert final_state["verification_result"]["value"] == 2.1
    diag_decisions = [d for d in final_state["decisions"] if d.agent == "diagnosis"]
    assert len(diag_decisions) == 2
    assert any(d.decision == "not resolved — reinvestigating" for d in final_state["decisions"])


def test_unrecoverable_incident_hits_strict_retry_limit_and_escalates():
    alert = dict(SAMPLE_ALERTS["unknown"])
    ctx = _fast_sim(
        alert,
        failure_injection={},
        unrecoverable_services={"notification-service"},
    )

    class _AlwaysRetryLLM(MockLLMClient):
        def diagnose(self, alert, logs, metrics, dependencies, previous_attempts=None, memory=None):
            return DiagnosisOutput(
                hypothesis="Persistent application saturation.",
                confidence=0.8,
                reasoning="High error rate persists.",
                category="application_error",
            ).model_dump() | {"validation_failed": False}

        def decide_action(self, diagnosis, severity, service="unknown", previous_attempts=None):
            action = "scale_service" if previous_attempts else "restart_service"
            args = {"service": service, "replicas": 4} if action == "scale_service" else {"service": service}
            return DecisionOutput(
                action=action,
                arguments=args,
                reasoning="Try alternative automated action.",
                confidence=0.8,
            ).model_dump() | {"validation_failed": False}

    app = build_graph(llm_client=_AlwaysRetryLLM(), max_remediation_loops=2)
    final_state = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "loop-exhausted", "sim_context": ctx}},
    )

    assert final_state["status"] == IncidentStatus.ESCALATED.value
    assert final_state["remediation_loops"] == 2
    assert final_state["verification_result"]["within_slo"] is False
    assert any(tc.tool_name == "page_oncall" for tc in final_state["tool_calls"])


def test_execution_agent_retries_once_then_escalates_on_double_failure():
    alert = dict(SAMPLE_ALERTS["unknown"])
    ctx = _fast_sim(alert, failure_injection={"restart_service": 5})
    app = build_graph(llm_client=MockLLMClient())
    final_state = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "double-fail", "sim_context": ctx}},
    )

    assert final_state["status"] == IncidentStatus.ESCALATED.value
    assert final_state["retry_count"] == 1
    restart_calls = [tc for tc in final_state["tool_calls"] if tc.tool_name == "restart_service"]
    assert len(restart_calls) == 2
    assert all(not tc.success for tc in restart_calls)
    assert any(tc.tool_name == "page_oncall" for tc in final_state["tool_calls"])


# ---------------------------------------------------------------------
# 4. Per-incident SimulationContext isolation
# ---------------------------------------------------------------------

def test_simulation_state_does_not_leak_across_runs():
    alert = dict(SAMPLE_ALERTS["unknown"])  # restart_service fails once per run, then succeeds
    app = build_graph(llm_client=MockLLMClient())

    run1 = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "iso-1", "sim_context": _fast_sim(alert)}},
    )
    run2 = app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "iso-2", "sim_context": _fast_sim(alert)}},
    )

    for run in (run1, run2):
        assert run["status"] == IncidentStatus.RESOLVED.value
        assert run["retry_count"] == 1
        restarts = [tc for tc in run["tool_calls"] if tc.tool_name == "restart_service"]
        assert len(restarts) == 2
        assert restarts[0].success is False
        assert restarts[1].success is True
        assert run["verification_result"]["within_slo"] is True
        assert run["verification_result"]["value"] <= alert["threshold"]


def test_standalone_tool_calls_do_not_share_global_call_counts():
    res1 = restart_service.invoke({"service": "svc-a"})
    res2 = restart_service.invoke({"service": "svc-b"})
    # Without an explicit SimulationContext, each standalone call gets a fresh isolated context.
    assert res1["success"] is False
    assert res2["success"] is False


# ---------------------------------------------------------------------
# 5. Clean LLM dependency injection
# ---------------------------------------------------------------------

def test_llm_dependency_injection_via_build_graph_and_config():
    class _SpyLLM(MockLLMClient):
        def __init__(self):
            self.calls = []

        def monitor(self, alert):
            self.calls.append("monitor")
            return super().monitor(alert)

        def diagnose(self, alert, logs, metrics, dependencies, previous_attempts=None, memory=None):
            self.calls.append("diagnose")
            return super().diagnose(alert, logs, metrics, dependencies, previous_attempts, memory)

    spy1 = _SpyLLM()
    spy2 = _SpyLLM()
    alert = dict(SAMPLE_ALERTS["payments"])

    app = build_graph(llm_client=spy1)
    app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "di-1", "sim_context": _fast_sim(alert)}},
    )
    assert spy1.calls == ["monitor", "diagnose"]
    assert not hasattr(agents, "llm")

    # Config-level override takes precedence without rebuilding graph.
    app.invoke(
        new_incident_state(alert),
        config={"configurable": {"thread_id": "di-2", "llm_client": spy2, "sim_context": _fast_sim(alert)}},
    )
    assert spy2.calls == ["monitor", "diagnose"]
    assert spy1.calls == ["monitor", "diagnose"]


def test_model_comparison_run_once_injects_without_global_mutation():
    spy = MockLLMClient()
    results = _run_once("mock-model", spy)
    assert set(results.keys()) == set(SAMPLE_ALERTS.keys())
    for name, traj in results.items():
        assert traj["status"] == EXPECTED_STATUS[name]
        assert _json_validity(traj) == 1.0


# ---------------------------------------------------------------------
# 6. Unified prompts.py + Pydantic validation
# ---------------------------------------------------------------------

def test_pydantic_schemas_reject_invalid_tool_args_and_bounds():
    with pytest.raises(Exception):
        DecisionOutput.model_validate(
            {
                "action": "delete_database",
                "arguments": {"service": "checkout-api"},
                "reasoning": "bad",
                "confidence": 0.9,
            }
        )

    with pytest.raises(Exception):
        DecisionOutput.model_validate(
            {
                "action": "scale_service",
                "arguments": {"service": "payments-worker", "replicas": 999},
                "reasoning": "out of bounds",
                "confidence": 0.9,
            }
        )

    with pytest.raises(Exception):
        TelemetryAlertModel.model_validate({"alert_id": "", "service": "x", "metric": "m", "value": 1, "threshold": 1, "severity": "high"})


def test_openai_compatible_client_uses_prompts_and_handles_fenced_or_bad_json(monkeypatch):
    fake_resp = MagicMock()
    captured_messages = []

    def fake_create(**kwargs):
        captured_messages.append(kwargs["messages"])
        return fake_resp

    fake_openai_mod = MagicMock()
    fake_openai_mod.OpenAI.return_value.chat.completions.create.side_effect = fake_create
    monkeypatch.setitem(sys.modules, "openai", fake_openai_mod)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    client = OpenAICompatibleClient(model="gpt-4.1", api_key_env="OPENAI_API_KEY")

    # Valid fenced JSON
    fake_resp.choices = [
        MagicMock(
            message=MagicMock(
                content='```json\n{"hypothesis": "OOM", "confidence": 0.9, "reasoning": "OOMKilled seen", "evidence_refs": ["log:OOM"], "category": "oom"}\n```'
            )
        )
    ]
    diag = client.diagnose(SAMPLE_ALERTS["payments"], {"error_lines": ["OOMKilled"]}, {}, {})
    assert diag["validation_failed"] is False
    assert diag["confidence"] == 0.9
    assert "SECURITY:" in captured_messages[0][0]["content"]
    assert "<alert_data>" in captured_messages[0][1]["content"]

    # Invalid decision payload (out-of-bounds replicas) triggers safe escalation fallback
    fake_resp.choices = [
        MagicMock(
            message=MagicMock(
                content=json.dumps(
                    {
                        "action": "scale_service",
                        "arguments": {"service": "payments-worker", "replicas": 500},
                        "reasoning": "scale huge",
                        "confidence": 0.9,
                    }
                )
            )
        )
    ]
    dec = client.decide_action(diag, severity="high", service="payments-worker")
    assert dec["validation_failed"] is True
    assert dec["action"] == "page_oncall"
    assert dec["confidence"] == 0.0


# ---------------------------------------------------------------------
# 7. Trajectory evaluator integrity & loop transition checks
# ---------------------------------------------------------------------

def test_trajectory_eval_rejects_resolved_when_slo_breached():
    bad_traj = {
        "alert": {"threshold": 5.0},
        "status": "resolved",
        "diagnosis": {"hypothesis": "App error", "confidence": 0.6},
        "verification_result": {"value": 44.4, "within_slo": True},
        "tool_calls": [
            {"tool_name": "query_logs", "success": True, "latency_ms": 50},
            {"tool_name": "get_metrics", "success": True, "latency_ms": 50},
            {"tool_name": "restart_service", "success": True, "latency_ms": 50},
            {"tool_name": "verify_slo", "success": True, "latency_ms": 50},
        ],
        "decisions": [
            {"agent": "monitor"},
            {"agent": "diagnosis"},
            {"agent": "decision"},
            {"agent": "execution"},
        ],
    }
    score = score_trajectory(bad_traj).as_dict()
    assert score["task_success"] is False
    assert score["state_consistency"] < 1.0
    assert any("Verification integrity violation" in n for n in score["notes"])


def test_trajectory_eval_accepts_valid_reinvestigation_loop():
    loop_traj = {
        "alert": {"threshold": 5.0},
        "status": "resolved",
        "diagnosis": {"hypothesis": "OOM", "confidence": 0.85},
        "verification_result": {"value": 2.1, "within_slo": True},
        "tool_calls": [
            {"tool_name": "query_logs", "success": True, "latency_ms": 50},
            {"tool_name": "get_metrics", "success": True, "latency_ms": 50},
            {"tool_name": "restart_service", "success": True, "latency_ms": 50},
            {"tool_name": "verify_slo", "success": True, "latency_ms": 50},
            {"tool_name": "query_logs", "success": True, "latency_ms": 50},
            {"tool_name": "scale_service", "success": True, "latency_ms": 50},
            {"tool_name": "verify_slo", "success": True, "latency_ms": 50},
        ],
        "decisions": [
            {"agent": "monitor"},
            {"agent": "diagnosis"},
            {"agent": "decision"},
            {"agent": "execution"},
            {"agent": "verification"},
            {"agent": "diagnosis"},
            {"agent": "decision"},
            {"agent": "execution"},
            {"agent": "verification"},
        ],
    }
    score = score_trajectory(loop_traj).as_dict()
    assert score["task_success"] is True
    assert score["state_consistency"] == 1.0
