"""P5 tests: 12-scenario benchmark suite, scoring, logging, token tracking, and Docker deployment artifacts."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import yaml  # type: ignore[import-untyped]

from evaluation.benchmark import BENCHMARK_SCENARIOS, run_benchmark
from evaluation.trajectory_eval import score_benchmark_scenario
from llm_client import OpenAICompatibleClient
from logging_config import JsonLogFormatter, redact_secrets

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_benchmark_has_all_12_required_scenarios():
    scenario_ids = [s["id"] for s in BENCHMARK_SCENARIOS]
    assert len(scenario_ids) == 12
    assert scenario_ids == [
        "01_high_cpu",
        "02_memory_exhaustion",
        "03_database_latency",
        "04_application_crash",
        "05_deployment_regression",
        "06_queue_backlog",
        "07_network_failure",
        "08_false_positive_alert",
        "09_unknown_incident",
        "10_tool_execution_failure",
        "11_conflicting_evidence",
        "12_failed_remediation_verification",
    ]


def test_run_benchmark_all_12_scenarios_pass_offline():
    report = run_benchmark(simulate_latency=False)
    summary = report["summary"]
    assert summary["scenario_count"] == 12
    assert summary["task_success_rate"] == 1.0
    assert summary["avg_verification_correctness"] == 1.0
    assert summary["avg_tool_selection_accuracy"] == 1.0
    assert summary["avg_unauthorized_action_rate"] == 0.0
    assert summary["avg_hallucinated_tool_rate"] == 0.0
    assert summary["avg_root_cause_accuracy"] == 1.0
    assert summary["avg_evidence_grounded_diagnosis"] == 1.0
    assert summary["avg_failure_recovery_rate"] == 1.0


def test_score_benchmark_scenario_flags_forbidden_action_and_status_mismatch():
    spec = {
        "id": "test_forbidden",
        "expected_terminal_status": "escalated",
        "expected_category": "database_latency",
        "ground_truth_keywords": ["database"],
        "expected_evidence": ["deadlock"],
        "expected_investigation_steps": ["query_logs", "get_metrics"],
        "allowed_actions": ["page_oncall"],
        "forbidden_actions": ["restart_service", "rollback_deployment"],
        "expected_verification_outcome": "skipped_escalated",
    }
    bad_trajectory = {
        "alert": {"service": "db-proxy", "metric": "p99_latency_ms", "threshold": 500.0},
        "status": "resolved",
        "diagnosis": {
            "category": "transient",
            "hypothesis": "Unrelated transient blip",
            "reasoning": "Transient network jitter",
            "evidence_refs": [],
        },
        "chosen_action": {"action": "restart_service", "arguments": {"service": "db-proxy"}},
        "decisions": [],
        "tool_calls": [
            {"tool_name": "query_logs", "arguments": {"service": "db-proxy"}, "result": {"ok": True}, "success": True, "latency_ms": 5.0},
            {"tool_name": "get_metrics", "arguments": {"service": "db-proxy"}, "result": {"ok": True}, "success": True, "latency_ms": 5.0},
            {"tool_name": "restart_service", "arguments": {"service": "db-proxy"}, "result": {"ok": True}, "success": True, "latency_ms": 5.0},
        ],
        "verification_result": {"within_slo": True},
        "wall_time_ms": 12.0,
        "token_usage": {"total_tokens": 0},
    }
    score = score_benchmark_scenario(bad_trajectory, spec)
    assert score.unauthorized_action_rate > 0.0
    assert score.verification_correctness == 0.0
    assert score.task_success is False
    assert score.root_cause_accuracy == 0.0


def test_score_benchmark_scenario_with_mock_judge_client():
    spec = BENCHMARK_SCENARIOS[0]
    report = run_benchmark(simulate_latency=False)
    traj = report["trajectories"][spec["id"]]

    judge = MagicMock()
    judge.complete.return_value = {"score": 0.92, "notes": "Well-grounded SRE diagnosis."}
    score = score_benchmark_scenario(traj, spec, judge_client=judge)
    assert score.llm_judge_reasoning_score == 0.92
    assert "Well-grounded" in (score.judge_notes or "")
    judge.complete.assert_called_once()


def test_openai_compatible_client_tracks_integer_token_usage(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    mock_client = MagicMock()
    mock_client.chat.completions.create.return_value = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok": true}'))],
        usage=SimpleNamespace(prompt_tokens=120, completion_tokens=45, total_tokens=165),
    )
    client = OpenAICompatibleClient(
        model="gpt-4.1",
        api_key_env="OPENAI_API_KEY",
    )
    client._client = mock_client
    raw = client._call("sys", "usr")
    assert raw == '{"ok": true}'
    usage = client.get_usage()
    assert usage == {
        "calls": 1,
        "prompt_tokens": 120,
        "completion_tokens": 45,
        "total_tokens": 165,
        "estimated_cost_usd": None,
    }
    client.reset_usage()
    assert client.get_usage()["total_tokens"] == 0


def test_structured_logging_redacts_secrets_and_formats_json():
    raw_secret = "Bearer sk-ant-secret1234567890 password=mysecretpass api_key=abc123456"
    redacted = redact_secrets(raw_secret)
    assert "sk-ant-secret" not in redacted
    assert "mysecretpass" not in redacted
    assert "abc123456" not in redacted
    assert "[REDACTED]" in redacted

    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="sre.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Connected with Authorization: Bearer supersecret_token_value",
        args=(),
        exc_info=None,
    )
    record.incident_id = "inc-42"  # type: ignore[attr-defined]
    payload = json.loads(formatter.format(record))
    assert payload["level"] == "INFO"
    assert payload["logger"] == "sre.test"
    assert payload["incident_id"] == "inc-42"
    assert "supersecret_token_value" not in payload["message"]
    assert "[REDACTED]" in payload["message"]


def test_deployment_artifacts_exist_and_are_well_formed():
    expected_files = [
        REPO_ROOT / "Dockerfile.backend",
        REPO_ROOT / "frontend" / "Dockerfile",
        REPO_ROOT / "frontend" / "nginx.conf",
        REPO_ROOT / "docker-compose.yml",
        REPO_ROOT / ".env.example",
    ]
    for path in expected_files:
        assert path.exists(), f"Missing deployment artifact: {path}"

    compose_data = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose_data["services"]
    assert {"postgres", "backend", "frontend"}.issubset(services.keys())
    assert "pgvector/pgvector" in services["postgres"]["image"]
    assert "backend" in services["frontend"]["depends_on"]
    assert "postgres" in services["backend"]["depends_on"]

    nginx_conf = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    assert "proxy_pass http://backend:8000" in nginx_conf
    assert "proxy_buffering off" in nginx_conf

    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "DATABASE_URL=" in env_example
    assert "ADAPTER_MODE=" in env_example
