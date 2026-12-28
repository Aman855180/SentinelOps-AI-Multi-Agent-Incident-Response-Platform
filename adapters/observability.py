"""
adapters/observability.py
-------------------------
Observability tool adapters supporting dual modes (`simulation` vs `integration`):
- PrometheusAdapter: metrics & SLO queries
- LokiAdapter: application log queries (with prompt-injection sanitization)
- GrafanaAdapter: dashboard annotations & alert rule status
- OpenTelemetryAdapter: distributed traces & dependency topology

Integration mode performs real authenticated HTTP requests only when configured
and NEVER reads `SimulationContext` or falls back to simulated success.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlencode

from pydantic import BaseModel, Field

from adapters.base import (
    AdapterError,
    BaseToolAdapter,
    ExecutionDeadline,
    IntegrationNotConfiguredError,
    build_auth_headers,
    http_get_json,
    sanitize_payload,
    validate_http_url,
)
from tools import SimulationContext, is_within_slo


# ---------------------------------------------------------------------
# Pydantic Response Validators
# ---------------------------------------------------------------------

class _PrometheusVectorResult(BaseModel):
    metric: dict[str, Any] = Field(default_factory=dict)
    value: list[Any] = Field(min_length=2)


class _PrometheusQueryData(BaseModel):
    resultType: str = "vector"
    result: list[_PrometheusVectorResult] = Field(default_factory=list)


class _PrometheusApiResponse(BaseModel):
    status: str
    data: _PrometheusQueryData = Field(default_factory=_PrometheusQueryData)


class _LokiStream(BaseModel):
    stream: dict[str, str] = Field(default_factory=dict)
    values: list[list[str]] = Field(default_factory=list)


class _LokiQueryData(BaseModel):
    resultType: str = "streams"
    result: list[_LokiStream] = Field(default_factory=list)


class _LokiApiResponse(BaseModel):
    status: str = "success"
    data: _LokiQueryData = Field(default_factory=_LokiQueryData)


# ---------------------------------------------------------------------
# Typed Input Schemas
# ---------------------------------------------------------------------

class QueryMetricsInput(BaseModel):
    service: str = Field(min_length=1)
    metric: str = Field(min_length=1)
    window_minutes: int = Field(default=60, ge=1, le=1440)


class VerifySLOInput(BaseModel):
    service: str = Field(min_length=1)
    metric: str = Field(min_length=1)
    threshold: Optional[float] = None
    comparison: str = Field(default="lte", pattern="^(lte|lt|gte|gt)$")


class QueryLogsInput(BaseModel):
    service: str = Field(min_length=1)
    minutes: int = Field(default=15, ge=1, le=1440)
    query_filter: Optional[str] = None


class GrafanaAnnotationsInput(BaseModel):
    service: str = Field(min_length=1)
    minutes: int = Field(default=60, ge=1, le=1440)


class QueryTracesInput(BaseModel):
    service: str = Field(min_length=1)
    minutes: int = Field(default=15, ge=1, le=1440)
    min_duration_ms: Optional[float] = Field(default=None, ge=0.0)


class DependencyHealthInput(BaseModel):
    service: str = Field(min_length=1)


# ---------------------------------------------------------------------
# Prometheus Adapter
# ---------------------------------------------------------------------

@dataclass
class PrometheusAdapter(BaseToolAdapter):
    name: str = "prometheus"
    base_url: Optional[str] = None
    bearer_token: Optional[str] = None
    require_auth: bool = False

    def _headers(self) -> dict[str, str]:
        if self.require_auth and not self.bearer_token:
            raise IntegrationNotConfiguredError("PROMETHEUS_TOKEN is required when require_auth=True.")
        return build_auth_headers(bearer_token=self.bearer_token)

    def _promql_candidates(self, service: str, metric: str) -> list[str]:
        """Build exact metric PromQL followed by computed SLI expressions when applicable."""
        candidates = [f'{metric}{{service="{service}"}}']
        if metric == "error_rate_pct":
            candidates.append(
                f'(sum(rate(http_request_errors_total{{service="{service}"}}[2m])) / '
                f'clamp_min(sum(rate(http_requests_total{{service="{service}"}}[2m])), 0.0001)) * 100'
            )
        elif metric == "p99_latency_ms":
            candidates.append(
                f'histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{{service="{service}"}}[2m]))) * 1000'
            )
        elif metric == "payment_failure_rate_pct":
            candidates.append(
                f'(sum(rate(payment_attempts_total{{service="{service}",outcome="failure"}}[2m])) / '
                f'clamp_min(sum(rate(payment_attempts_total{{service="{service}"}}[2m])), 0.0001)) * 100'
            )
        return candidates

    def query_metrics(
        self,
        params: QueryMetricsInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.base_url:
                raise IntegrationNotConfiguredError("PROMETHEUS_URL is not configured for integration mode.")
            base = validate_http_url(self.base_url, "PROMETHEUS_URL")
            headers = self._headers()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            observed_at = datetime.now(timezone.utc).isoformat()
            last_promql = ""
            for promql in self._promql_candidates(params.service, params.metric):
                last_promql = promql
                url = f"{base}/api/v1/query?{urlencode({'query': promql})}"
                raw_payload = http_get_json(url, headers=headers, timeout_s=timeout)
                try:
                    parsed = _PrometheusApiResponse.model_validate(raw_payload)
                except Exception as exc:
                    raise AdapterError(f"Invalid Prometheus API response schema: {exc}") from exc
                if parsed.status != "success":
                    raise AdapterError(f"Prometheus query failed: {raw_payload}")
                if parsed.data.result:
                    raw_val = float(parsed.data.result[0].value[1])
                    return {
                        "service": params.service,
                        "metric": params.metric,
                        "current_value": raw_val,
                        "threshold": None,
                        "trend": "observed",
                        "mode": "integration",
                        "source": "prometheus",
                        "evidence_source": "prometheus",
                        "query": promql,
                        "observed_at": observed_at,
                        "series_count": len(parsed.data.result),
                    }
            raise AdapterError(f"Prometheus returned no series for {last_promql}")

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(cancel_event=cancel)
        current_value = sim_ctx.get_metric_value(params.service, params.metric)
        threshold = sim_ctx.get_threshold(params.service, params.metric)
        return {
            "service": params.service,
            "metric": params.metric,
            "current_value": current_value,
            "threshold": threshold,
            "trend": "increasing" if current_value > threshold else "stable",
            "mode": "simulation",
            "source": "prometheus-sim",
        }

    def verify_slo(
        self,
        params: VerifySLOInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if params.threshold is None:
                raise IntegrationNotConfiguredError(
                    "Integration mode verify_slo requires an explicit numeric threshold (never falls back to simulation defaults)."
                )
            metric_res = self.query_metrics(
                QueryMetricsInput(service=params.service, metric=params.metric),
                None,
                deadline=deadline,
            )
            actual_value = float(metric_res["current_value"])
            effective_threshold = float(params.threshold)
            within_slo = is_within_slo(actual_value, effective_threshold, comparison=params.comparison)
            return {
                "service": params.service,
                "metric": params.metric,
                "value": actual_value,
                "threshold": effective_threshold,
                "comparison": params.comparison,
                "within_slo": within_slo,
                "mode": "integration",
                "source": "prometheus",
                "evidence_source": "prometheus",
                "query": metric_res.get("query"),
                "observed_at": metric_res.get("observed_at"),
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(cancel_event=cancel)
        actual_value = sim_ctx.get_metric_value(params.service, params.metric)
        effective_threshold = sim_ctx.get_threshold(params.service, params.metric, explicit=params.threshold)
        within_slo = is_within_slo(actual_value, effective_threshold, comparison=params.comparison)
        return {
            "service": params.service,
            "metric": params.metric,
            "value": actual_value,
            "threshold": effective_threshold,
            "comparison": params.comparison,
            "within_slo": within_slo,
            "mode": "simulation",
            "source": "prometheus-sim",
        }


# ---------------------------------------------------------------------
# Loki Adapter
# ---------------------------------------------------------------------

@dataclass
class LokiAdapter(BaseToolAdapter):
    name: str = "loki"
    base_url: Optional[str] = None
    bearer_token: Optional[str] = None
    org_id: Optional[str] = None
    require_auth: bool = False

    def query_logs(
        self,
        params: QueryLogsInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.base_url:
                raise IntegrationNotConfiguredError("LOKI_URL is not configured for integration mode.")
            if self.require_auth and not self.bearer_token:
                raise IntegrationNotConfiguredError("LOKI_TOKEN is required when require_auth=True.")
            base = validate_http_url(self.base_url, "LOKI_URL")
            extra = {"X-Scope-OrgID": self.org_id} if self.org_id else {}
            headers = build_auth_headers(bearer_token=self.bearer_token, extra_headers=extra)
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            logql = f'{{service="{params.service}"}}'
            if params.query_filter:
                logql += f' |= "{params.query_filter}"'
            url = f"{base}/loki/api/v1/query_range?{urlencode({'query': logql, 'limit': 50})}"
            raw_payload = http_get_json(url, headers=headers, timeout_s=timeout)
            try:
                parsed = _LokiApiResponse.model_validate(raw_payload)
            except Exception as exc:
                raise AdapterError(f"Invalid Loki API response schema: {exc}") from exc
            lines = [entry[1] for stream in parsed.data.result for entry in stream.values if len(entry) >= 2]
            return sanitize_payload(
                {
                    "service": params.service,
                    "window_minutes": params.minutes,
                    "error_lines": lines[:50],
                    "line_count": len(lines[:50]),
                    "mode": "integration",
                    "source": "loki",
                    "evidence_source": "loki",
                    "query": logql,
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(cancel_event=cancel)
        lines = list(sim_ctx.canned_logs.get(params.service, []))
        if params.query_filter:
            lines = [line for line in lines if params.query_filter.lower() in line.lower()]
        return sanitize_payload(
            {
                "service": params.service,
                "window_minutes": params.minutes,
                "error_lines": lines,
                "mode": "simulation",
                "source": "loki-sim",
            }
        )


# ---------------------------------------------------------------------
# Grafana Adapter
# ---------------------------------------------------------------------

@dataclass
class GrafanaAdapter(BaseToolAdapter):
    name: str = "grafana"
    base_url: Optional[str] = None
    api_token: Optional[str] = None

    def get_dashboard_annotations(
        self,
        params: GrafanaAnnotationsInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.base_url:
                raise IntegrationNotConfiguredError("GRAFANA_URL is not configured for integration mode.")
            if not self.api_token:
                raise IntegrationNotConfiguredError("GRAFANA_API_TOKEN is required for Grafana integration mode.")
            base = validate_http_url(self.base_url, "GRAFANA_URL")
            headers = build_auth_headers(bearer_token=self.api_token)
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            url = f"{base}/api/annotations?{urlencode({'tags': params.service, 'limit': 20})}"
            payload = http_get_json(url, headers=headers, timeout_s=timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "annotations": payload if isinstance(payload, list) else payload.get("annotations", []),
                    "mode": "integration",
                    "source": "grafana",
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 60, cancel_event=cancel)
        canned_annotations = {
            "checkout-api": [{"text": "DB connection pool saturation alert firing", "tags": ["database", "latency"]}],
            "payments-worker": [{"text": "Container memory limit 512Mi exceeded", "tags": ["oom", "memory"]}],
            "notification-service": [{"text": "Deploy v2.14.3 rolled out 18m ago", "tags": ["deploy", "v2.14.3"]}],
        }
        return {
            "service": params.service,
            "annotations": canned_annotations.get(params.service, []),
            "mode": "simulation",
            "source": "grafana-sim",
        }


# ---------------------------------------------------------------------
# OpenTelemetry Adapter
# ---------------------------------------------------------------------

@dataclass
class OpenTelemetryAdapter(BaseToolAdapter):
    name: str = "opentelemetry"
    endpoint: Optional[str] = None
    bearer_token: Optional[str] = None
    require_auth: bool = False

    def _headers(self) -> dict[str, str]:
        if self.require_auth and not self.bearer_token:
            raise IntegrationNotConfiguredError("OTEL_TOKEN is required when require_auth=True.")
        return build_auth_headers(bearer_token=self.bearer_token)

    def query_traces(
        self,
        params: QueryTracesInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.endpoint:
                raise IntegrationNotConfiguredError("OTEL_QUERY_URL is not configured for integration mode.")
            base = validate_http_url(self.endpoint, "OTEL_QUERY_URL")
            headers = self._headers()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            url = f"{base}/api/traces?{urlencode({'service': params.service, 'limit': 20})}"
            payload = http_get_json(url, headers=headers, timeout_s=timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "traces": payload.get("data", []),
                    "mode": "integration",
                    "source": "opentelemetry",
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 80, cancel_event=cancel)
        canned_traces = {
            "checkout-api": [
                {"span": "POST /checkout", "duration_ms": 4210, "status": "ERROR", "blocked_on": "postgres.query"}
            ],
            "payments-worker": [
                {"span": "worker.process_batch", "duration_ms": 920, "status": "ERROR", "error": "OOMKilled"}
            ],
            "notification-service": [
                {"span": "dispatch.send", "duration_ms": 45, "status": "ERROR", "error": "NullPointerException"}
            ],
        }
        traces = canned_traces.get(params.service, [])
        if params.min_duration_ms is not None:
            traces = [t for t in traces if t.get("duration_ms", 0) >= params.min_duration_ms]
        return {
            "service": params.service,
            "window_minutes": params.minutes,
            "traces": traces,
            "mode": "simulation",
            "source": "otel-sim",
        }

    def check_dependency_health(
        self,
        params: DependencyHealthInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.endpoint:
                raise IntegrationNotConfiguredError("OTEL_QUERY_URL is not configured for integration mode.")
            base = validate_http_url(self.endpoint, "OTEL_QUERY_URL")
            headers = self._headers()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            url = f"{base}/api/dependencies?{urlencode({'service': params.service})}"
            payload = http_get_json(url, headers=headers, timeout_s=timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "dependencies": payload.get("dependencies", {}),
                    "mode": "integration",
                    "source": "opentelemetry",
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(cancel_event=cancel)
        return {
            "service": params.service,
            "dependencies": sim_ctx.get_dependencies(params.service),
            "mode": "simulation",
            "source": "otel-sim",
        }
