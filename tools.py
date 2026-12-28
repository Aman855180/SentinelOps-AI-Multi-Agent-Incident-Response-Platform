"""
tools.py
--------
Simulated production tools for offline execution and testing, with strict
per-incident isolation via `SimulationContext` + `contextvars`.

Design notes:
- No module-level mutable `_call_counts` or shared simulation state: each
  graph invocation runs inside its own `SimulationContext`, so failure
  injection (`restart_service` failing on attempt 1) and metric changes never
  leak across incidents or concurrent runs.
- `verify_slo` checks the actual simulated post-remediation metric against
  the configured SLO threshold using `is_within_slo()`, rather than returning
  a random number with a hardcoded `within_slo=True`.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import random
import threading
import time
from typing import Any, Callable, Iterator, Optional

from langchain_core.tools import tool

DEFAULT_FAILURE_INJECTION: dict[str, int] = {
    "restart_service": 1,  # first call in a run fails, retry succeeds
}
# Preserved as a read-only reference for documentation/tests.
FAILURE_INJECTION: dict[str, int] = dict(DEFAULT_FAILURE_INJECTION)

DEFAULT_METRIC_THRESHOLDS: dict[str, float] = {
    "error_rate_pct": 5.0,
    "p99_latency_ms": 800.0,
    "memory_usage_pct": 90.0,
    "cpu_usage_pct": 85.0,
    "queue_depth": 100.0,
}

DEFAULT_CANNED_LOGS: dict[str, list[str]] = {
    "checkout-api": [
        "ConnectionPoolTimeoutError: pool exhausted after 30s",
        "psycopg2.OperationalError: too many connections",
    ],
    "payments-worker": [
        "OOMKilled: container exceeded 512Mi memory limit",
    ],
    "notification-service": [
        "NullPointerException in notification dispatch handler",
    ],
}


def is_within_slo(value: float, threshold: float, comparison: str = "lte") -> bool:
    """Deterministic SLO threshold check."""
    if comparison == "gte":
        return value >= threshold
    if comparison == "lt":
        return value < threshold
    if comparison == "gt":
        return value > threshold
    return value <= threshold


@dataclass
class SimulationContext:
    """Isolated, per-incident simulation environment."""

    failure_injection: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_FAILURE_INJECTION))
    call_counts: dict[str, int] = field(default_factory=dict)
    service_metrics: dict[tuple[str, str], float] = field(default_factory=dict)
    service_thresholds: dict[tuple[str, str], float] = field(default_factory=dict)
    canned_logs: dict[str, list[str]] = field(
        default_factory=lambda: {k: list(v) for k, v in DEFAULT_CANNED_LOGS.items()}
    )
    dependency_health: dict[str, dict[str, str]] = field(default_factory=dict)
    unrecoverable_services: set[str] = field(default_factory=set)
    # Optional hook: (service, metric, action_name, attempt_num) -> new_value
    remediation_hook: Optional[Callable[[str, str, str, int], Optional[float]]] = None
    simulate_latency: bool = True

    def should_fail(self, tool_name: str) -> bool:
        count = self.call_counts.get(tool_name, 0) + 1
        self.call_counts[tool_name] = count
        return count <= self.failure_injection.get(tool_name, 0)

    def seed_alert(self, alert: dict[str, Any]) -> None:
        service = alert.get("service")
        metric = alert.get("metric")
        if service and metric:
            key = (service, metric)
            if key not in self.service_metrics and "value" in alert:
                self.service_metrics[key] = float(alert["value"])
            if key not in self.service_thresholds and "threshold" in alert:
                self.service_thresholds[key] = float(alert["threshold"])

    def get_metric_value(self, service: str, metric: str) -> float:
        key = (service, metric)
        if key in self.service_metrics:
            return round(self.service_metrics[key], 2)
        threshold = self.get_threshold(service, metric)
        return round(threshold * 1.25, 2)

    def get_threshold(self, service: str, metric: str, explicit: Optional[float] = None) -> float:
        if explicit is not None:
            return float(explicit)
        return self.service_thresholds.get(
            (service, metric),
            DEFAULT_METRIC_THRESHOLDS.get(metric, 80.0),
        )

    def get_dependencies(self, service: str) -> dict[str, str]:
        if service in self.dependency_health:
            return dict(self.dependency_health[service])
        return {
            "database": "degraded" if service == "checkout-api" else "healthy",
            "cache": "healthy",
            "queue": "healthy",
        }

    def apply_remediation(
        self,
        service: str,
        action_name: str,
        factor: float = 0.45,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        """Update simulated metrics for `service` after a successful remediation tool."""
        if cancel_event is not None and cancel_event.is_set():
            raise TimeoutError(f"Operation '{action_name}' cancelled before applying remediation.")

        attempt_num = self.call_counts.get(action_name, 0)
        # Update all tracked metrics for this service (or a default if none seeded yet).
        keys = [k for k in self.service_metrics if k[0] == service]
        if not keys:
            keys = [(service, "error_rate_pct")]
            self.service_metrics[keys[0]] = self.get_threshold(*keys[0]) * 1.5

        for svc, metric in keys:
            if cancel_event is not None and cancel_event.is_set():
                raise TimeoutError(f"Operation '{action_name}' cancelled before applying remediation.")
            if self.remediation_hook is not None:
                hooked = self.remediation_hook(svc, metric, action_name, attempt_num)
                if hooked is not None:
                    self.service_metrics[(svc, metric)] = float(hooked)
                    continue

            if svc in self.unrecoverable_services:
                # Remediation succeeded at tool level, but underlying fault persists.
                continue

            threshold = self.get_threshold(svc, metric)
            self.service_metrics[(svc, metric)] = round(max(0.1, threshold * factor), 2)

    def maybe_sleep(
        self,
        min_ms: int = 40,
        max_ms: int = 220,
        cancel_event: Optional[threading.Event] = None,
    ) -> float:
        if not self.simulate_latency:
            if cancel_event is not None and cancel_event.is_set():
                raise TimeoutError("Operation cancelled due to timeout.")
            return 0.0
        delay = random.uniform(min_ms, max_ms) / 1000.0
        if cancel_event is not None:
            if cancel_event.wait(delay):
                raise TimeoutError("Operation cancelled due to timeout.")
        else:
            time.sleep(delay)
        return delay * 1000.0


_sim_ctx_var: ContextVar[Optional[SimulationContext]] = ContextVar("sim_ctx", default=None)


def create_simulation_context(
    alert: Optional[dict[str, Any]] = None,
    **kwargs: Any,
) -> SimulationContext:
    """Create a fresh per-incident `SimulationContext`, optionally seeded from an alert."""
    ctx = SimulationContext(**kwargs)
    if alert:
        ctx.seed_alert(alert)
    return ctx


def get_current_simulation_context() -> Optional[SimulationContext]:
    return _sim_ctx_var.get()


@contextmanager
def simulation_context(ctx: Optional[SimulationContext] = None) -> Iterator[SimulationContext]:
    """Bind a `SimulationContext` to the current execution context."""
    active = ctx if ctx is not None else SimulationContext()
    token = _sim_ctx_var.set(active)
    try:
        yield active
    finally:
        _sim_ctx_var.reset(token)


def _get_ctx() -> SimulationContext:
    ctx = _sim_ctx_var.get()
    if ctx is not None:
        return ctx
    # Ephemeral fallback so standalone tool invocations never share global state.
    return SimulationContext()


# ---------------------------------------------------------------------
# Diagnosis-time tools
# ---------------------------------------------------------------------

@tool
def query_logs(service: str, minutes: int = 15) -> dict:
    """Fetch recent error logs for a service from the log aggregator."""
    ctx = _get_ctx()
    ctx.maybe_sleep()
    return {
        "service": service,
        "window_minutes": minutes,
        "error_lines": list(ctx.canned_logs.get(service, [])),
    }


@tool
def get_metrics(service: str, metric: str) -> dict:
    """Fetch the current value and 1-hour trend for a service metric."""
    ctx = _get_ctx()
    ctx.maybe_sleep()
    current_value = ctx.get_metric_value(service, metric)
    threshold = ctx.get_threshold(service, metric)
    trend = "increasing" if current_value > threshold else "stable"
    return {
        "service": service,
        "metric": metric,
        "current_value": current_value,
        "threshold": threshold,
        "trend": trend,
    }


@tool
def check_dependency_health(service: str) -> dict:
    """Check health of a service's declared upstream dependencies."""
    ctx = _get_ctx()
    ctx.maybe_sleep()
    return {
        "service": service,
        "dependencies": ctx.get_dependencies(service),
    }


# ---------------------------------------------------------------------
# Execution-time tools
# ---------------------------------------------------------------------

@tool
def restart_service(service: str) -> dict:
    """Restart a service's pods/instances via the orchestrator."""
    ctx = _get_ctx()
    latency = ctx.maybe_sleep(100, 300)
    if ctx.should_fail("restart_service"):
        return {
            "service": service,
            "success": False,
            "error": "OrchestratorTimeoutError: rollout status check timed out",
            "latency_ms": latency,
        }
    ctx.apply_remediation(service, "restart_service", factor=0.4)
    return {"service": service, "success": True, "latency_ms": latency}


@tool
def scale_service(service: str, replicas: int) -> dict:
    """Scale a service to a target replica count."""
    ctx = _get_ctx()
    latency = ctx.maybe_sleep()
    ctx.call_counts["scale_service"] = ctx.call_counts.get("scale_service", 0) + 1
    if ctx.call_counts["scale_service"] <= ctx.failure_injection.get("scale_service", 0):
        return {
            "service": service,
            "replicas": replicas,
            "success": False,
            "error": "SchedulerCapacityError: insufficient nodes for requested replicas",
            "latency_ms": latency,
        }
    ctx.apply_remediation(service, "scale_service", factor=0.55)
    return {"service": service, "replicas": replicas, "success": True, "latency_ms": latency}


@tool
def rollback_deployment(service: str, to_version: Optional[str] = None) -> dict:
    """Roll a service back to its last known-good deployment."""
    ctx = _get_ctx()
    latency = ctx.maybe_sleep(150, 350)
    ctx.call_counts["rollback_deployment"] = ctx.call_counts.get("rollback_deployment", 0) + 1
    if ctx.call_counts["rollback_deployment"] <= ctx.failure_injection.get("rollback_deployment", 0):
        return {
            "service": service,
            "rolled_back_to": to_version or "previous-stable",
            "success": False,
            "error": "DeploymentLockError: concurrent rollout in progress",
            "latency_ms": latency,
        }
    ctx.apply_remediation(service, "rollback_deployment", factor=0.35)
    return {
        "service": service,
        "rolled_back_to": to_version or "previous-stable",
        "success": True,
        "latency_ms": latency,
    }


@tool
def page_oncall(service: str, severity: str, summary: str) -> dict:
    """Escalate to a human on-call engineer when automated remediation is unsafe."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 80)
    ctx.call_counts["page_oncall"] = ctx.call_counts.get("page_oncall", 0) + 1
    # Note: paging a human never mutates infrastructure metrics.
    return {"service": service, "paged": True, "severity": severity, "summary": summary, "success": True}


# ---------------------------------------------------------------------
# Verification-time tools
# ---------------------------------------------------------------------

@tool
def verify_slo(
    service: str,
    metric: str,
    threshold: Optional[float] = None,
    comparison: str = "lte",
) -> dict:
    """Re-check the triggering metric against its SLO threshold post-remediation."""
    ctx = _get_ctx()
    ctx.maybe_sleep()
    actual_value = ctx.get_metric_value(service, metric)
    effective_threshold = ctx.get_threshold(service, metric, explicit=threshold)
    within_slo = is_within_slo(actual_value, effective_threshold, comparison=comparison)
    return {
        "service": service,
        "metric": metric,
        "value": actual_value,
        "threshold": effective_threshold,
        "comparison": comparison,
        "within_slo": within_slo,
    }


@tool
def query_traces(service: str, minutes: int = 15, min_duration_ms: Optional[float] = None) -> dict:
    """Fetch recent distributed trace spans for a service."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 80)
    return {"service": service, "window_minutes": minutes, "traces": []}


@tool
def get_dashboard_annotations(service: str, minutes: int = 60) -> dict:
    """Fetch recent Grafana dashboard annotations and alert markers for a service."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 60)
    return {"service": service, "window_minutes": minutes, "annotations": []}


@tool
def inspect_pods(service: str, namespace: str = "default") -> dict:
    """Inspect Kubernetes pod status and restart counts for a service."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 70)
    return {"service": service, "namespace": namespace, "pods": []}


@tool
def inspect_deployment(service: str, namespace: str = "default") -> dict:
    """Inspect Kubernetes deployment replica counts and container image."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 70)
    return {"service": service, "namespace": namespace, "replicas": 2, "ready_replicas": 2}


@tool
def get_pod_logs(service: str, pod_name: Optional[str] = None, namespace: str = "default", tail_lines: int = 50) -> dict:
    """Retrieve recent container logs from a service pod."""
    ctx = _get_ctx()
    ctx.maybe_sleep(20, 70)
    return {"service": service, "pod_name": pod_name or f"{service}-0", "logs": list(ctx.canned_logs.get(service, []))}


@tool
def get_recent_deployments(service: str, hours: int = 24) -> dict:
    """Fetch recent deployment history and release versions for a service."""
    ctx = _get_ctx()
    ctx.maybe_sleep(15, 50)
    return {"service": service, "hours": hours, "recent_deployments": []}


ALL_TOOLS = [
    query_logs,
    get_metrics,
    check_dependency_health,
    query_traces,
    get_dashboard_annotations,
    inspect_pods,
    inspect_deployment,
    get_pod_logs,
    get_recent_deployments,
    restart_service,
    scale_service,
    rollback_deployment,
    page_oncall,
    verify_slo,
]

TOOLS_BY_NAME = {t.name: t for t in ALL_TOOLS}
