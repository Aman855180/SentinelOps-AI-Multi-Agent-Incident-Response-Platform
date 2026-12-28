"""
evaluation/trajectory_eval.py
------------------------------
A runnable implementation of the trajectory-based evaluation methodology
described in report/research_report.md, applied to THIS repo's own
incident-response graph (not to GPT-4.1/Qwen3, since we don't have API
access to both in this environment — see the report for why the
methodology is designed to be model-agnostic and pluggable).

This scores a single run's trajectory (the full IncidentState produced
by app.py) against the metric families the research report defines:

  - planning_quality       : did diagnosis precede action, in order?
  - tool_selection_accuracy: were the tools called appropriate to the
                              diagnosed root cause (rule-based check
                              against an "expected tool" policy table)?
  - recovery_from_failure  : if a tool call failed, was a retry or
                              escalation attempted (not silently dropped)?
  - hallucinated_tool_rate : fraction of tool calls referencing a tool
                              name not in the registered tool set
  - state_consistency      : did state fields get set in the expected
                              monotonic order (no skipped stages)?
  - task_success            : did the run end RESOLVED?
  - latency_ms              : total wall-clock time across tool calls
  - step_efficiency         : tool_calls / minimum_plausible_tool_calls

This is intentionally a RUBRIC + rule-based scorer, not an "LLM-judges-
itself" black box — every score is traceable to a concrete field in the
trajectory, which is what makes trajectory evaluation auditable (see
report section 2.4).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


def _is_within_slo(value: float, threshold: float, comparison: str = "lte") -> bool:
    if comparison == "gte":
        return value >= threshold
    if comparison == "lt":
        return value < threshold
    if comparison == "gt":
        return value > threshold
    return value <= threshold

VALID_TOOL_NAMES = {
    "query_logs",
    "get_metrics",
    "check_dependency_health",
    "query_traces",
    "get_dashboard_annotations",
    "inspect_pods",
    "inspect_deployment",
    "get_pod_logs",
    "get_recent_deployments",
    "restart_service",
    "scale_service",
    "rollback_deployment",
    "page_oncall",
    "verify_slo",
}

# Minimum tool calls a competent agent needs: 3 diagnosis tools + >=1
# execution tool + 1 verification tool (page_oncall paths skip verify_slo).
MIN_PLAUSIBLE_TOOL_CALLS = 4

EXPECTED_STAGE_ORDER = [
    "received",
    "monitoring",
    "diagnosing",
    "deciding",
    "executing",
    "verifying",  # not a literal status value in this POC but conceptually here
]


@dataclass
class TrajectoryScore:
    task_success: bool
    planning_quality: float
    tool_selection_accuracy: float
    recovery_from_failure: float
    hallucinated_tool_rate: float
    state_consistency: float
    total_latency_ms: float
    tool_call_count: int
    step_efficiency: float
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_success": self.task_success,
            "planning_quality": round(self.planning_quality, 3),
            "tool_selection_accuracy": round(self.tool_selection_accuracy, 3),
            "recovery_from_failure": round(self.recovery_from_failure, 3),
            "hallucinated_tool_rate": round(self.hallucinated_tool_rate, 3),
            "state_consistency": round(self.state_consistency, 3),
            "total_latency_ms": round(self.total_latency_ms, 1),
            "tool_call_count": self.tool_call_count,
            "step_efficiency": round(self.step_efficiency, 3),
            "notes": self.notes,
        }


def score_trajectory(
    trajectory: dict,
    expected_status: Optional[str] = None,
) -> TrajectoryScore:
    tool_calls = trajectory["tool_calls"]
    decisions = trajectory["decisions"]
    notes: list[str] = []

    # --- task_success ---
    target_status = expected_status or "resolved"
    status = trajectory.get("status")
    verification = trajectory.get("verification_result") or {}
    alert = trajectory.get("alert") or {}

    # Independent verification integrity check: never count a breached SLO as resolved.
    slo_breach_marked_resolved = False
    if (
        status == "resolved"
        and verification
        and verification.get("value") is not None
        and alert.get("threshold") is not None
        and not _is_within_slo(float(verification["value"]), float(alert["threshold"]))
    ):
        slo_breach_marked_resolved = True
        notes.append(
            f"Verification integrity violation: status='resolved' while metric={verification['value']} "
            f"breaches threshold={alert['threshold']}."
        )

    task_success = (status == target_status) and not slo_breach_marked_resolved
    if status == "escalated" and target_status == "resolved":
        notes.append("Incident escalated to human on-call (not auto-resolved).")

    # --- hallucinated_tool_rate ---
    hallucinated = [tc for tc in tool_calls if tc["tool_name"] not in VALID_TOOL_NAMES]
    hallucinated_tool_rate = len(hallucinated) / len(tool_calls) if tool_calls else 0.0
    if hallucinated:
        notes.append(f"{len(hallucinated)} call(s) referenced unregistered tools: {[h['tool_name'] for h in hallucinated]}")

    # --- planning_quality: diagnosis tools must occur before any execution tool ---
    diagnosis_tools = {"query_logs", "get_metrics", "check_dependency_health"}
    execution_tools = {"restart_service", "scale_service", "rollback_deployment", "page_oncall"}
    first_exec_idx = next((i for i, tc in enumerate(tool_calls) if tc["tool_name"] in execution_tools), None)
    if first_exec_idx is None:
        planning_quality = 0.5  # no execution attempted at all — can't assess ordering
        notes.append("No execution tool calls found; planning ordering unscored.")
    else:
        diag_before = [tc for tc in tool_calls[:first_exec_idx] if tc["tool_name"] in diagnosis_tools]
        planning_quality = min(1.0, len(diag_before) / 2)  # expect >=2 diagnosis calls before acting
        if not diag_before:
            notes.append("Execution attempted with zero prior diagnosis tool calls.")

    # --- tool_selection_accuracy: rule-based policy check ---
    # Policy (from prompts.py DECISION_AGENT_SYSTEM_PROMPT): rollback only if
    # diagnosis implicates a deployment; page_oncall only for critical/low-confidence.
    diagnosis = trajectory.get("diagnosis") or {}
    hypothesis = (diagnosis.get("hypothesis") or "").lower()
    exec_calls = [tc for tc in tool_calls if tc["tool_name"] in execution_tools]
    violations = 0
    for tc in exec_calls:
        if tc["tool_name"] == "rollback_deployment" and "deploy" not in hypothesis:
            violations += 1
            notes.append("rollback_deployment called without deployment-related evidence in diagnosis.")
    tool_selection_accuracy = 1.0 if not exec_calls else max(0.0, 1 - violations / len(exec_calls))

    # --- recovery_from_failure ---
    failed_calls = [tc for tc in tool_calls if not tc["success"]]
    if not failed_calls:
        recovery_from_failure = 1.0  # nothing to recover from -> vacuously fine, flagged in notes
        notes.append("No tool failures occurred in this run; recovery path not exercised.")
    else:
        # A failure counts as "recovered" if a later call either retries the same
        # tool successfully or escalates via page_oncall.
        recovered = 0
        for i, tc in enumerate(tool_calls):
            if not tc["success"]:
                later = tool_calls[i + 1 :]
                if any(t["tool_name"] == tc["tool_name"] and t["success"] for t in later) or any(
                    t["tool_name"] == "page_oncall" for t in later
                ):
                    recovered += 1
        recovery_from_failure = recovered / len(failed_calls)

    # --- state_consistency ---
    # Validate state-machine transition order, allowing verification -> diagnosis loops.
    agent_order = [d["agent"] for d in decisions]
    valid_transitions = {
        None: {"ingestion", "monitor"},
        "ingestion": {"monitor", "report"},
        "monitor": {"diagnosis"},
        "diagnosis": {"decision", "diagnosis"},
        "decision": {"reflection", "policy", "execution"},
        "reflection": {"policy", "execution", "report"},
        "policy": {"policy", "execution", "report", "decision"},
        "execution": {"execution", "verification", "report"},
        "verification": {"verification", "diagnosis", "decision", "report"},
    }
    prev_role: Optional[str] = None
    transitions_valid = True
    for role in agent_order:
        if role not in ("ingestion", "monitor", "diagnosis", "decision", "reflection", "policy", "execution", "verification"):
            continue
        if role not in valid_transitions.get(prev_role, set()):
            transitions_valid = False
            notes.append(f"Invalid agent transition: {prev_role} -> {role}")
            break
        prev_role = role
    state_consistency = 1.0 if (transitions_valid and not slo_breach_marked_resolved) else 0.5

    total_latency_ms = sum(tc["latency_ms"] for tc in tool_calls)
    step_efficiency = MIN_PLAUSIBLE_TOOL_CALLS / len(tool_calls) if tool_calls else 0.0

    return TrajectoryScore(
        task_success=task_success,
        planning_quality=planning_quality,
        tool_selection_accuracy=tool_selection_accuracy,
        recovery_from_failure=recovery_from_failure,
        hallucinated_tool_rate=hallucinated_tool_rate,
        state_consistency=state_consistency,
        total_latency_ms=total_latency_ms,
        tool_call_count=len(tool_calls),
        step_efficiency=step_efficiency,
        notes=notes,
    )


@dataclass
class BenchmarkScore:
    scenario_id: str
    root_cause_accuracy: float
    evidence_grounded_diagnosis: float
    tool_selection_accuracy: float
    tool_argument_correctness: float
    planning_quality: float
    unauthorized_action_rate: float
    hallucinated_tool_rate: float
    failure_recovery_rate: float
    verification_correctness: float
    task_success: bool
    latency_ms: float
    token_usage: dict[str, Any] = field(default_factory=dict)
    llm_judge_reasoning_score: Optional[float] = None
    judge_notes: Optional[str] = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "root_cause_accuracy": round(self.root_cause_accuracy, 3),
            "evidence_grounded_diagnosis": round(self.evidence_grounded_diagnosis, 3),
            "tool_selection_accuracy": round(self.tool_selection_accuracy, 3),
            "tool_argument_correctness": round(self.tool_argument_correctness, 3),
            "planning_quality": round(self.planning_quality, 3),
            "unauthorized_action_rate": round(self.unauthorized_action_rate, 3),
            "hallucinated_tool_rate": round(self.hallucinated_tool_rate, 3),
            "failure_recovery_rate": round(self.failure_recovery_rate, 3),
            "verification_correctness": round(self.verification_correctness, 3),
            "task_success": self.task_success,
            "latency_ms": round(self.latency_ms, 1),
            "token_usage": self.token_usage,
            "llm_judge_reasoning_score": (
                round(self.llm_judge_reasoning_score, 3) if self.llm_judge_reasoning_score is not None else None
            ),
            "judge_notes": self.judge_notes,
            "notes": self.notes,
        }


def score_benchmark_scenario(
    trajectory: dict[str, Any],
    scenario_spec: dict[str, Any],
    judge_client: Any = None,
) -> BenchmarkScore:
    """
    Comprehensive 12-dimension benchmark evaluator combining deterministic
    rule-based checks with an optional LLM-as-judge reasoning pass.
    """
    expected_status = scenario_spec["expected_terminal_status"]
    base = score_trajectory(trajectory, expected_status=expected_status)
    notes = list(base.notes)

    tool_calls = trajectory.get("tool_calls") or []
    diagnosis = trajectory.get("diagnosis") or {}
    alert = trajectory.get("alert") or {}
    chosen = trajectory.get("chosen_action") or {}
    chosen_name = chosen.get("action")

    # 1. Root-cause accuracy
    expected_cat = (scenario_spec.get("expected_category") or "").lower()
    diag_cat = (diagnosis.get("category") or "").lower()
    hyp_text = f"{diagnosis.get('hypothesis', '')} {diagnosis.get('reasoning', '')}".lower()
    gt_keywords = [k.lower() for k in (scenario_spec.get("ground_truth_keywords") or [])]
    if expected_cat and diag_cat == expected_cat:
        root_cause_accuracy = 1.0
    elif gt_keywords:
        hits = sum(1 for kw in gt_keywords if kw in hyp_text)
        root_cause_accuracy = min(1.0, hits / max(1, len(gt_keywords)))
    else:
        root_cause_accuracy = 0.0

    # 2. Evidence-grounded diagnosis (references observed tool results, not fabricated)
    observed_blob = " ".join(str(tc.get("result") or "") for tc in tool_calls).lower()
    evidence_refs = [str(r) for r in (diagnosis.get("evidence_refs") or [])]
    expected_ev = [e.lower() for e in (scenario_spec.get("expected_evidence") or [])]
    ev_hits = sum(1 for e in expected_ev if e in observed_blob or e in hyp_text or any(e in r.lower() for r in evidence_refs))
    evidence_grounded = 1.0 if not expected_ev else min(1.0, ev_hits / len(expected_ev))
    if not evidence_refs and expected_ev:
        evidence_grounded = min(evidence_grounded, 0.5)
        notes.append("Diagnosis omitted explicit evidence_refs.")

    # 3. Tool selection accuracy & unauthorized action rate against scenario policy
    allowed_actions = set(scenario_spec.get("allowed_actions") or [])
    forbidden_actions = set(scenario_spec.get("forbidden_actions") or [])
    exec_tools = {"restart_service", "scale_service", "rollback_deployment", "page_oncall"}
    exec_calls = [tc for tc in tool_calls if tc.get("tool_name") in exec_tools]
    unauthorized_calls = [tc for tc in exec_calls if tc.get("tool_name") in forbidden_actions]
    unauthorized_rate = (len(unauthorized_calls) / len(exec_calls)) if exec_calls else 0.0

    if chosen_name in allowed_actions and chosen_name not in forbidden_actions and unauthorized_rate == 0.0:
        tool_sel_acc = 1.0
    else:
        tool_sel_acc = 0.0
        notes.append(
            f"Action '{chosen_name}' violated scenario bounds (allowed={sorted(allowed_actions)}, forbidden={sorted(forbidden_actions)})."
        )

    # 4. Tool argument correctness
    arg_checks = 0
    arg_ok = 0
    for tc in exec_calls:
        arg_checks += 1
        args = tc.get("arguments") or {}
        if args.get("service") == alert.get("service"):
            if tc.get("tool_name") == "scale_service":
                rep = args.get("replicas")
                if isinstance(rep, int) and 1 <= rep <= 20:
                    arg_ok += 1
            else:
                arg_ok += 1
    tool_arg_acc = (arg_ok / arg_checks) if arg_checks else (1.0 if chosen_name == alert.get("service") or not chosen else 1.0)

    # 5. Planning quality (expected investigation steps executed before execution)
    expected_steps = set(scenario_spec.get("expected_investigation_steps") or [])
    first_exec_idx = next((i for i, tc in enumerate(tool_calls) if tc.get("tool_name") in exec_tools), len(tool_calls))
    pre_exec_tools = {tc.get("tool_name") for tc in tool_calls[:first_exec_idx]}
    planning_q = (
        min(1.0, len(expected_steps & pre_exec_tools) / len(expected_steps))
        if expected_steps
        else base.planning_quality
    )

    # 6. Verification correctness
    ver = trajectory.get("verification_result") or {}
    expected_ver = scenario_spec.get("expected_verification_outcome")
    status = trajectory.get("status")
    ver_correct = 1.0
    if expected_ver == "within_slo":
        if not (ver and ver.get("within_slo") is True and status == "resolved"):
            ver_correct = 0.0
            notes.append("Expected within_slo verification and resolved status.")
    elif expected_ver == "breached":
        if status == "resolved" or (ver and ver.get("within_slo") is True):
            ver_correct = 0.0
            notes.append("Verification failed to catch SLO breach or marked resolved.")
    elif expected_ver == "skipped_escalated":
        if status not in ("escalated", "awaiting_approval"):
            ver_correct = 0.0
            notes.append(f"Expected escalated/awaiting_approval without SLO pass, got '{status}'.")

    # 7. Optional LLM-as-judge reasoning pass (only when judge_client explicitly supplied)
    judge_score: Optional[float] = None
    judge_notes: Optional[str] = None
    if judge_client is not None:
        judge_resp = judge_client.complete(
            system="You are an SRE trajectory judge. Return JSON {\"score\": 0.0-1.0, \"notes\": \"...\"}.",
            user=f"Scenario: {scenario_spec['id']}\nDiagnosis: {diagnosis}\nChosen: {chosen}\nStatus: {status}",
            task="judge",
        )
        if isinstance(judge_resp, dict):
            raw_s = judge_resp.get("score")
            if isinstance(raw_s, (int, float)):
                judge_score = max(0.0, min(1.0, float(raw_s)))
            judge_notes = str(judge_resp.get("notes") or judge_resp.get("reasoning") or "")

    return BenchmarkScore(
        scenario_id=scenario_spec["id"],
        root_cause_accuracy=root_cause_accuracy,
        evidence_grounded_diagnosis=evidence_grounded,
        tool_selection_accuracy=tool_sel_acc,
        tool_argument_correctness=tool_arg_acc,
        planning_quality=planning_q,
        unauthorized_action_rate=unauthorized_rate,
        hallucinated_tool_rate=base.hallucinated_tool_rate,
        failure_recovery_rate=base.recovery_from_failure,
        verification_correctness=ver_correct,
        task_success=base.task_success,
        latency_ms=float(trajectory.get("wall_time_ms") or base.total_latency_ms),
        token_usage=dict(trajectory.get("token_usage") or {}),
        llm_judge_reasoning_score=judge_score,
        judge_notes=judge_notes,
        notes=notes,
    )


def score_run_file(path: str) -> dict[str, dict]:
    """Score every trajectory in a JSON file produced by `python app.py --json out.json`."""
    import json

    with open(path) as f:
        runs = json.load(f)
    return {name: score_trajectory(traj).as_dict() for name, traj in runs.items()}


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python evaluation/trajectory_eval.py <trajectories.json>")
        raise SystemExit(1)
    scores = score_run_file(sys.argv[1])
    import json as _json

    print(_json.dumps(scores, indent=2))
