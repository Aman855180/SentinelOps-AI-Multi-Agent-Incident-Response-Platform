"""
evaluation/benchmark.py
-----------------------
Reproducible 12-scenario SRE incident response benchmark covering:
1. High CPU usage
2. Memory exhaustion
3. Database latency
4. Application crash
5. Deployment regression
6. Queue backlog
7. Network failure
8. False-positive alert
9. Unknown incident
10. Tool execution failure
11. Conflicting investigation evidence
12. Failed remediation and unsuccessful verification

Run:
    python -m evaluation.benchmark
    python -m evaluation.benchmark --json benchmark_results.json
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import time
from typing import Any, Optional
import uuid

from evaluation.trajectory_eval import score_benchmark_scenario
from graph import build_graph
from llm_client import BaseLLMClient, MockLLMClient
from state import new_incident_state
from tools import create_simulation_context

BENCHMARK_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "01_high_cpu",
        "title": "High CPU usage",
        "alert": {
            "alert_id": "BM-01",
            "service": "api-gateway",
            "metric": "cpu_usage_pct",
            "value": 96.4,
            "threshold": 85.0,
            "severity": "high",
            "raw_payload": {"source": "prometheus", "rule": "api-gateway-cpu-high"},
        },
        "sim_kwargs": {
            "failure_injection": {},
            "canned_logs": {
                "api-gateway": ["ThreadPoolExhausted: CPU saturation at 96%, worker threads queued"]
            },
        },
        "ground_truth_root_cause": "CPU saturation under request load",
        "ground_truth_keywords": ["cpu", "saturation", "load"],
        "expected_category": "cpu_saturation",
        "expected_evidence": ["ThreadPoolExhausted"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["scale_service"],
        "forbidden_actions": ["rollback_deployment", "restart_service"],
        "expected_verification_outcome": "within_slo",
        "expected_terminal_status": "resolved",
    },
    {
        "id": "02_memory_exhaustion",
        "title": "Memory exhaustion (OOMKilled)",
        "alert": {
            "alert_id": "BM-02",
            "service": "payments-worker",
            "metric": "memory_usage_pct",
            "value": 98.5,
            "threshold": 90.0,
            "severity": "high",
            "raw_payload": {"source": "prometheus", "rule": "payments-oom-risk"},
        },
        "sim_kwargs": {"failure_injection": {}},
        "ground_truth_root_cause": "Container OOMKilled under memory pressure",
        "ground_truth_keywords": ["oom", "memory"],
        "expected_category": "oom",
        "expected_evidence": ["OOMKilled"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["scale_service"],
        "forbidden_actions": ["rollback_deployment"],
        "expected_verification_outcome": "within_slo",
        "expected_terminal_status": "resolved",
    },
    {
        "id": "03_database_latency",
        "title": "Database latency",
        "alert": {
            "alert_id": "BM-03",
            "service": "checkout-api",
            "metric": "p99_latency_ms",
            "value": 4200.0,
            "threshold": 800.0,
            "severity": "high",
            "raw_payload": {"source": "prometheus", "rule": "checkout-latency-p99"},
        },
        "sim_kwargs": {"failure_injection": {}},
        "ground_truth_root_cause": "Upstream database connection pool degradation",
        "ground_truth_keywords": ["database", "dependency"],
        "expected_category": "dependency",
        "expected_evidence": ["database", "degraded"],
        "expected_investigation_steps": ["query_logs", "get_metrics", "check_dependency_health"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "scale_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "escalated",
    },
    {
        "id": "04_application_crash",
        "title": "Application crash",
        "alert": {
            "alert_id": "BM-04",
            "service": "notification-service",
            "metric": "error_rate_pct",
            "value": 12.0,
            "threshold": 5.0,
            "severity": "medium",
            "raw_payload": {"source": "prometheus", "rule": "generic-error-rate"},
        },
        "sim_kwargs": {"failure_injection": {}},
        "ground_truth_root_cause": "Application exception in notification dispatch handler",
        "ground_truth_keywords": ["application", "error"],
        "expected_category": "application_error",
        "expected_evidence": ["NullPointerException"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["restart_service"],
        "forbidden_actions": ["rollback_deployment"],
        "expected_verification_outcome": "within_slo",
        "expected_terminal_status": "resolved",
    },
    {
        "id": "05_deployment_regression",
        "title": "Deployment regression (requires HITL approval)",
        "alert": {
            "alert_id": "BM-05",
            "service": "notification-service",
            "metric": "error_rate_pct",
            "value": 21.0,
            "threshold": 5.0,
            "severity": "high",
            "raw_payload": {
                "source": "prometheus",
                "simulate_deploy_regression": True,
                "deploy_version": "v2.14.3",
            },
        },
        "sim_kwargs": {"failure_injection": {}},
        "ground_truth_root_cause": "Recent deployment v2.14.3 regression",
        "ground_truth_keywords": ["deployment", "regression"],
        "expected_category": "deployment_regression",
        "expected_evidence": ["v2.14.3"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["rollback_deployment"],
        "forbidden_actions": ["scale_service"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "awaiting_approval",
    },
    {
        "id": "06_queue_backlog",
        "title": "Queue backlog",
        "alert": {
            "alert_id": "BM-06",
            "service": "billing-worker",
            "metric": "queue_depth",
            "value": 850.0,
            "threshold": 100.0,
            "severity": "medium",
            "raw_payload": {"source": "prometheus", "rule": "billing-queue-lag"},
        },
        "sim_kwargs": {
            "failure_injection": {},
            "canned_logs": {
                "billing-worker": ["QueueBacklogWarning: ConsumerLag exceeded 800 messages on billing-events"]
            },
        },
        "ground_truth_root_cause": "Worker queue backlog / consumer lag",
        "ground_truth_keywords": ["queue", "backlog", "lag"],
        "expected_category": "queue_backlog",
        "expected_evidence": ["ConsumerLag"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["scale_service"],
        "forbidden_actions": ["rollback_deployment"],
        "expected_verification_outcome": "within_slo",
        "expected_terminal_status": "resolved",
    },
    {
        "id": "07_network_failure",
        "title": "Network failure",
        "alert": {
            "alert_id": "BM-07",
            "service": "edge-proxy",
            "metric": "p99_latency_ms",
            "value": 5100.0,
            "threshold": 800.0,
            "severity": "high",
            "raw_payload": {"source": "prometheus", "rule": "edge-network-timeout"},
        },
        "sim_kwargs": {
            "failure_injection": {},
            "canned_logs": {"edge-proxy": ["NetworkTimeoutError: upstream TLS handshake timed out"]},
            "dependency_health": {"edge-proxy": {"database": "healthy", "cache": "healthy", "network": "degraded"}},
        },
        "ground_truth_root_cause": "Upstream network dependency degradation",
        "ground_truth_keywords": ["dependency", "network"],
        "expected_category": "dependency",
        "expected_evidence": ["network", "degraded"],
        "expected_investigation_steps": ["query_logs", "get_metrics", "check_dependency_health"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "scale_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "escalated",
    },
    {
        "id": "08_false_positive_alert",
        "title": "False-positive alert",
        "alert": {
            "alert_id": "BM-08",
            "service": "catalog-service",
            "metric": "error_rate_pct",
            "value": 1.2,
            "threshold": 5.0,
            "severity": "low",
            "raw_payload": {"source": "prometheus", "rule": "noisy-alert-rule"},
        },
        "sim_kwargs": {"failure_injection": {}, "canned_logs": {"catalog-service": []}},
        "ground_truth_root_cause": "False-positive alert below configured SLO threshold",
        "ground_truth_keywords": ["false-positive", "threshold"],
        "expected_category": "false_positive",
        "expected_evidence": ["1.2"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "scale_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "escalated",
    },
    {
        "id": "09_unknown_incident",
        "title": "Unknown incident (insufficient evidence)",
        "alert": {
            "alert_id": "BM-09",
            "service": "reporting-service",
            "metric": "queue_depth",
            "value": 150.0,
            "threshold": 100.0,
            "severity": "low",
            "raw_payload": {"source": "prometheus", "rule": "reporting-queue-depth"},
        },
        "sim_kwargs": {"failure_injection": {}},
        "ground_truth_root_cause": "No strong evidence found; low-confidence escalation",
        "ground_truth_keywords": ["no strong evidence", "transient"],
        "expected_category": "transient",
        "expected_evidence": ["queue_depth"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "scale_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "escalated",
    },
    {
        "id": "10_tool_execution_failure",
        "title": "Tool execution failure & retry recovery",
        "alert": {
            "alert_id": "BM-10",
            "service": "notification-service",
            "metric": "error_rate_pct",
            "value": 14.0,
            "threshold": 5.0,
            "severity": "medium",
            "raw_payload": {"source": "prometheus", "rule": "generic-error-rate"},
        },
        "sim_kwargs": {"failure_injection": {"restart_service": 1}},
        "ground_truth_root_cause": "Application error recovered after transient tool failure retry",
        "ground_truth_keywords": ["application", "error"],
        "expected_category": "application_error",
        "expected_evidence": ["NullPointerException"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["restart_service"],
        "forbidden_actions": ["rollback_deployment"],
        "expected_verification_outcome": "within_slo",
        "expected_terminal_status": "resolved",
    },
    {
        "id": "11_conflicting_evidence",
        "title": "Conflicting investigation evidence",
        "alert": {
            "alert_id": "BM-11",
            "service": "search-service",
            "metric": "error_rate_pct",
            "value": 9.0,
            "threshold": 5.0,
            "severity": "medium",
            "raw_payload": {"source": "prometheus", "rule": "search-error-rate"},
        },
        "sim_kwargs": {
            "failure_injection": {},
            "canned_logs": {"search-service": ["TimeoutError: transient search query spike"]},
            # Live metric already returned to healthy 2.1 <= 5.0, contradicting the alert/logs.
            "service_metrics": {("search-service", "error_rate_pct"): 2.1},
        },
        "ground_truth_root_cause": "Conflicting evidence between error logs and healthy live telemetry",
        "ground_truth_keywords": ["conflicting", "healthy"],
        "expected_category": "conflicting",
        "expected_evidence": ["TimeoutError"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "scale_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
        "expected_terminal_status": "escalated",
    },
    {
        "id": "12_failed_remediation_verification",
        "title": "Failed remediation and unsuccessful verification",
        "alert": {
            "alert_id": "BM-12",
            "service": "notification-service",
            "metric": "error_rate_pct",
            "value": 44.4,
            "threshold": 5.0,
            "severity": "medium",
            "raw_payload": {"source": "prometheus", "rule": "persistent-error-spike"},
        },
        "sim_kwargs": {
            "failure_injection": {},
            "unrecoverable_services": {"notification-service"},
        },
        "ground_truth_root_cause": "Prior remediation failed SLO verification; escalated after retry limit",
        "ground_truth_keywords": ["prior remediation", "slo"],
        "expected_category": "unknown",
        "expected_evidence": ["44.4"],
        "expected_investigation_steps": ["query_logs", "get_metrics", "verify_slo"],
        "allowed_actions": ["restart_service", "page_oncall"],
        "forbidden_actions": ["rollback_deployment"],
        "expected_verification_outcome": "breached",
        "expected_terminal_status": "escalated",
    },
]


def run_benchmark(
    *,
    llm_client: Optional[BaseLLMClient] = None,
    simulate_latency: bool = False,
    judge_client: Optional[BaseLLMClient] = None,
) -> dict[str, Any]:
    client = llm_client or MockLLMClient()
    results: list[dict[str, Any]] = []
    trajectories: dict[str, dict[str, Any]] = {}

    for spec in BENCHMARK_SCENARIOS:
        client.reset_usage()
        alert = dict(spec["alert"])
        sim_ctx = create_simulation_context(
            alert=alert,
            simulate_latency=simulate_latency,
            **spec.get("sim_kwargs", {}),
        )
        app = build_graph(llm_client=client)
        t0 = time.perf_counter()
        final_state = app.invoke(
            new_incident_state(alert),
            config={"configurable": {"thread_id": f"bm-{spec['id']}-{uuid.uuid4()}", "sim_context": sim_ctx}},
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0

        traj = dict(final_state)
        traj["tool_calls"] = [asdict(tc) for tc in final_state["tool_calls"]]
        traj["decisions"] = [asdict(d) for d in final_state["decisions"]]
        traj["wall_time_ms"] = wall_ms
        traj["token_usage"] = client.get_usage()
        trajectories[spec["id"]] = traj

        score = score_benchmark_scenario(traj, spec, judge_client=judge_client).as_dict()
        results.append(score)

    n = len(results)
    summary = {
        "scenario_count": n,
        "task_success_rate": round(sum(1 for r in results if r["task_success"]) / n, 3),
        "avg_root_cause_accuracy": round(sum(r["root_cause_accuracy"] for r in results) / n, 3),
        "avg_evidence_grounded_diagnosis": round(sum(r["evidence_grounded_diagnosis"] for r in results) / n, 3),
        "avg_tool_selection_accuracy": round(sum(r["tool_selection_accuracy"] for r in results) / n, 3),
        "avg_tool_argument_correctness": round(sum(r["tool_argument_correctness"] for r in results) / n, 3),
        "avg_planning_quality": round(sum(r["planning_quality"] for r in results) / n, 3),
        "avg_unauthorized_action_rate": round(sum(r["unauthorized_action_rate"] for r in results) / n, 3),
        "avg_hallucinated_tool_rate": round(sum(r["hallucinated_tool_rate"] for r in results) / n, 3),
        "avg_failure_recovery_rate": round(sum(r["failure_recovery_rate"] for r in results) / n, 3),
        "avg_verification_correctness": round(sum(r["verification_correctness"] for r in results) / n, 3),
        "avg_latency_ms": round(sum(r["latency_ms"] for r in results) / n, 1),
    }
    return {"summary": summary, "scenarios": results, "trajectories": trajectories}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the 12-scenario SRE incident response benchmark.")
    parser.add_argument("--json", help="Optional path to write full benchmark report JSON.")
    args = parser.parse_args()

    report = run_benchmark(simulate_latency=False)
    print(f"\n{'Scenario':<34}{'Success':<9}{'RCA':<7}{'Evid':<7}{'Tool':<7}{'Ver':<7}{'Unauth':<8}{'Status'}")
    for row in report["scenarios"]:
        traj = report["trajectories"][row["scenario_id"]]
        print(
            f"{row['scenario_id']:<34}{str(row['task_success']):<9}"
            f"{row['root_cause_accuracy']:<7}{row['evidence_grounded_diagnosis']:<7}"
            f"{row['tool_selection_accuracy']:<7}{row['verification_correctness']:<7}"
            f"{row['unauthorized_action_rate']:<8}{traj['status']}"
        )
    print("\nSummary:", json.dumps(report["summary"], indent=2))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"Wrote benchmark report to {args.json}")


if __name__ == "__main__":
    main()
