"""
adapters/registry.py
--------------------
Unified adapter bundle and guarded tool executor enforcing:
- RBAC agent permissions (`policy.is_tool_permitted`)
- Pydantic input validation
- Timeout enforcement + cooperative cancellation + uncertain-mutation quarantine
- Idempotency protection on mutating tools
- Strict separation between `simulation` and `integration` modes
- Structured audit logging
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from typing import Any, Callable, Optional

from pydantic import BaseModel

from adapters.base import (
    AdapterMode,
    ToolAuditRecord,
    ToolExecutionResult,
    ToolRuntimeState,
    canonical_idempotency_key,
    logger,
)
from adapters.infrastructure import (
    DemoPlatformAdapter,
    DeploymentHistoryAdapter,
    DeploymentHistoryInput,
    DisableFaultInput,
    GetPodLogsInput,
    InspectDemoServiceInput,
    InspectDeploymentInput,
    InspectPodsInput,
    KubernetesAdapter,
    NotificationAdapter,
    PageOncallInput,
    RestartServiceInput,
    RestoreServiceInput,
    RollbackDeploymentInput,
    ScaleServiceInput,
)
from adapters.observability import (
    DependencyHealthInput,
    GrafanaAdapter,
    GrafanaAnnotationsInput,
    LokiAdapter,
    OpenTelemetryAdapter,
    PrometheusAdapter,
    QueryLogsInput,
    QueryMetricsInput,
    QueryTracesInput,
    VerifySLOInput,
)
from policy import MUTATING_TOOLS, is_tool_permitted
from tools import SimulationContext, get_current_simulation_context


@dataclass(frozen=True)
class ToolSpec:
    name: str
    adapter_name: str
    input_model: type[BaseModel]
    handler: Callable[..., dict[str, Any]]
    mutating: bool = False
    timeout_s: float = 5.0


@dataclass
class AdapterBundle:
    """Self-contained per-run adapter ecosystem supporting simulation or integration mode."""

    mode: AdapterMode = "simulation"
    sim_context: Optional[SimulationContext] = None
    runtime: ToolRuntimeState = field(default_factory=ToolRuntimeState)
    prometheus: PrometheusAdapter = field(init=False)
    loki: LokiAdapter = field(init=False)
    grafana: GrafanaAdapter = field(init=False)
    otel: OpenTelemetryAdapter = field(init=False)
    kubernetes: KubernetesAdapter = field(init=False)
    deployments: DeploymentHistoryAdapter = field(init=False)
    oncall: NotificationAdapter = field(init=False)
    demo_platform: DemoPlatformAdapter = field(init=False)
    specs: dict[str, ToolSpec] = field(init=False)

    def __init__(
        self,
        mode: AdapterMode = "simulation",
        sim_context: Optional[SimulationContext] = None,
        run_id: str = "default",
        timeout_s: float = 5.0,
        prometheus_url: Optional[str] = None,
        prometheus_token: Optional[str] = None,
        loki_url: Optional[str] = None,
        loki_token: Optional[str] = None,
        loki_org_id: Optional[str] = None,
        grafana_url: Optional[str] = None,
        grafana_token: Optional[str] = None,
        otel_url: Optional[str] = None,
        otel_token: Optional[str] = None,
        kubeconfig_path: Optional[str] = None,
        in_cluster: bool = False,
        deployments_url: Optional[str] = None,
        deployments_token: Optional[str] = None,
        oncall_webhook_url: Optional[str] = None,
        oncall_token: Optional[str] = None,
        demo_service_urls: Optional[dict[str, str]] = None,
        demo_control_token: Optional[str] = None,
        require_auth: bool = False,
    ) -> None:
        self.mode = mode
        # Integration mode must never rely on a SimulationContext.
        if mode == "integration":
            self.sim_context = None
        else:
            self.sim_context = sim_context if sim_context is not None else SimulationContext()
        self.runtime = ToolRuntimeState(mode=mode, run_id=run_id)

        self.prometheus = PrometheusAdapter(
            mode=mode,
            timeout_s=timeout_s,
            base_url=prometheus_url,
            bearer_token=prometheus_token,
            require_auth=require_auth,
        )
        self.loki = LokiAdapter(
            mode=mode,
            timeout_s=timeout_s,
            base_url=loki_url,
            bearer_token=loki_token,
            org_id=loki_org_id,
            require_auth=require_auth,
        )
        self.grafana = GrafanaAdapter(mode=mode, timeout_s=timeout_s, base_url=grafana_url, api_token=grafana_token)
        self.otel = OpenTelemetryAdapter(
            mode=mode,
            timeout_s=timeout_s,
            endpoint=otel_url,
            bearer_token=otel_token,
            require_auth=require_auth,
        )
        self.kubernetes = KubernetesAdapter(
            mode=mode,
            timeout_s=timeout_s,
            kubeconfig_path=kubeconfig_path,
            in_cluster=in_cluster,
        )
        self.deployments = DeploymentHistoryAdapter(
            mode=mode,
            timeout_s=timeout_s,
            base_url=deployments_url,
            api_token=deployments_token,
        )
        self.oncall = NotificationAdapter(
            mode=mode,
            timeout_s=timeout_s,
            webhook_url=oncall_webhook_url,
            auth_token=oncall_token,
        )
        self.demo_platform = DemoPlatformAdapter(
            mode=mode,
            timeout_s=timeout_s,
            service_urls=dict(demo_service_urls or {}),
            control_token=demo_control_token,
        )

        self.specs = {
            "query_logs": ToolSpec("query_logs", "loki", QueryLogsInput, self.loki.query_logs, False, timeout_s),
            "get_metrics": ToolSpec("get_metrics", "prometheus", QueryMetricsInput, self.prometheus.query_metrics, False, timeout_s),
            "verify_slo": ToolSpec("verify_slo", "prometheus", VerifySLOInput, self.prometheus.verify_slo, False, timeout_s),
            "get_dashboard_annotations": ToolSpec(
                "get_dashboard_annotations", "grafana", GrafanaAnnotationsInput, self.grafana.get_dashboard_annotations, False, timeout_s
            ),
            "query_traces": ToolSpec("query_traces", "opentelemetry", QueryTracesInput, self.otel.query_traces, False, timeout_s),
            "check_dependency_health": ToolSpec(
                "check_dependency_health", "opentelemetry", DependencyHealthInput, self.otel.check_dependency_health, False, timeout_s
            ),
            "inspect_pods": ToolSpec("inspect_pods", "kubernetes", InspectPodsInput, self.kubernetes.inspect_pods, False, timeout_s),
            "inspect_deployment": ToolSpec(
                "inspect_deployment", "kubernetes", InspectDeploymentInput, self.kubernetes.inspect_deployment, False, timeout_s
            ),
            "get_pod_logs": ToolSpec("get_pod_logs", "kubernetes", GetPodLogsInput, self.kubernetes.get_pod_logs, False, timeout_s),
            "get_recent_deployments": ToolSpec(
                "get_recent_deployments", "deployments", DeploymentHistoryInput, self.deployments.get_recent_deployments, False, timeout_s
            ),
            "inspect_demo_service": ToolSpec(
                "inspect_demo_service", "demo_platform", InspectDemoServiceInput, self.demo_platform.inspect_demo_service, False, timeout_s
            ),
            "restart_service": ToolSpec("restart_service", "kubernetes", RestartServiceInput, self.kubernetes.restart_service, True, timeout_s),
            "scale_service": ToolSpec("scale_service", "kubernetes", ScaleServiceInput, self.kubernetes.scale_service, True, timeout_s),
            "rollback_deployment": ToolSpec(
                "rollback_deployment", "kubernetes", RollbackDeploymentInput, self.kubernetes.rollback_deployment, True, timeout_s
            ),
            "disable_fault": ToolSpec(
                "disable_fault", "demo_platform", DisableFaultInput, self.demo_platform.disable_fault, True, timeout_s
            ),
            "restore_service_state": ToolSpec(
                "restore_service_state", "demo_platform", RestoreServiceInput, self.demo_platform.restore_service_state, True, timeout_s
            ),
            "page_oncall": ToolSpec("page_oncall", "oncall", PageOncallInput, self.oncall.page_oncall, True, timeout_s),
        }

    def _adapter_for(self, adapter_name: str):
        return {
            "prometheus": self.prometheus,
            "loki": self.loki,
            "grafana": self.grafana,
            "opentelemetry": self.otel,
            "kubernetes": self.kubernetes,
            "deployments": self.deployments,
            "oncall": self.oncall,
            "demo_platform": self.demo_platform,
        }[adapter_name]

    def execute(
        self,
        agent_role: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        idempotency_key: Optional[str] = None,
        enforce_permissions: bool = True,
    ) -> ToolExecutionResult:
        spec = self.specs.get(tool_name)
        if spec is None:
            res = ToolExecutionResult(
                tool_name=tool_name,
                adapter="unknown",
                mode=self.mode,
                source="registry",
                success=False,
                error=f"Unregistered tool '{tool_name}'.",
            )
            self.runtime.audit_log.append(
                ToolAuditRecord(
                    agent_role=agent_role,
                    tool_name=tool_name,
                    adapter="unknown",
                    mode=self.mode,
                    arguments=arguments,
                    allowed=False,
                    policy_reason="unregistered_tool",
                    success=False,
                    error=res.error,
                )
            )
            return res

        # 1. Permission check.
        if enforce_permissions:
            permitted, reason = is_tool_permitted(agent_role, tool_name)
            if not permitted:
                res = ToolExecutionResult(
                    tool_name=tool_name,
                    adapter=spec.adapter_name,
                    mode=self.mode,
                    source="policy",
                    success=False,
                    error=reason,
                )
                with self.runtime.lock:
                    self.runtime.audit_log.append(
                        ToolAuditRecord(
                            agent_role=agent_role,
                            tool_name=tool_name,
                            adapter=spec.adapter_name,
                            mode=self.mode,
                            arguments=arguments,
                            allowed=False,
                            policy_reason=reason,
                            success=False,
                            error=reason,
                        )
                    )
                return res

        # 2. Typed Pydantic input validation.
        try:
            validated_input = spec.input_model.model_validate(arguments)
        except Exception as exc:
            err = f"Invalid arguments for '{tool_name}': {exc}"
            res = ToolExecutionResult(
                tool_name=tool_name,
                adapter=spec.adapter_name,
                mode=self.mode,
                source="validation",
                success=False,
                error=err,
            )
            self.runtime.audit_log.append(
                ToolAuditRecord(
                    agent_role=agent_role,
                    tool_name=tool_name,
                    adapter=spec.adapter_name,
                    mode=self.mode,
                    arguments=arguments,
                    allowed=True,
                    policy_reason="validation_failed",
                    success=False,
                    error=err,
                )
            )
            return res

        validated_args = validated_input.model_dump()
        is_mutating = spec.mutating or (tool_name in MUTATING_TOOLS)

        # 2b. Quarantine check: block automatic retries on uncertain timed-out mutations.
        target_service = str(validated_args.get("service") or "")
        quarantine_key = f"{target_service}:{tool_name}"
        if is_mutating and tool_name != "page_oncall" and quarantine_key in self.runtime.quarantined_targets:
            q_reason = self.runtime.quarantined_targets[quarantine_key]
            err = f"Blocked retry on quarantined target '{quarantine_key}': {q_reason}"
            res = ToolExecutionResult(
                tool_name=tool_name,
                adapter=spec.adapter_name,
                mode=self.mode,
                source="quarantine",
                success=False,
                uncertain_mutation=True,
                error=err,
            )
            self.runtime.audit_log.append(
                ToolAuditRecord(
                    agent_role=agent_role,
                    tool_name=tool_name,
                    adapter=spec.adapter_name,
                    mode=self.mode,
                    arguments=validated_args,
                    allowed=False,
                    policy_reason="quarantined_uncertain_mutation",
                    success=False,
                    uncertain_mutation=True,
                    error=err,
                )
            )
            return res

        # 3. Idempotency check for mutating tools.
        eff_key: Optional[str] = None
        if is_mutating:
            eff_key = idempotency_key or canonical_idempotency_key(
                tool_name, validated_args, scope=self.runtime.run_id
            )
            cached = self.runtime.idempotency_cache.get(eff_key)
            if cached is not None and cached.success:
                replay = cached.model_copy(update={"cached_idempotent": True})
                self.runtime.audit_log.append(
                    ToolAuditRecord(
                        agent_role=agent_role,
                        tool_name=tool_name,
                        adapter=spec.adapter_name,
                        mode=self.mode,
                        arguments=validated_args,
                        allowed=True,
                        policy_reason="idempotent_replay",
                        success=True,
                        idempotency_key=eff_key,
                        cached_idempotent=True,
                    )
                )
                return replay

        # 4. Timeout-enforced adapter call (integration mode NEVER accesses sim_ctx).
        active_sim = None if self.mode == "integration" else (get_current_simulation_context() or self.sim_context)
        adapter = self._adapter_for(spec.adapter_name)
        data, timed_out, err, latency_ms, cancel_guaranteed = adapter._run_with_timeout(
            spec.handler,
            validated_input,
            active_sim,
            timeout_s=spec.timeout_s,
            mutating=is_mutating,
        )

        uncertain_mutation = bool(is_mutating and timed_out and not cancel_guaranteed)
        if uncertain_mutation and target_service:
            self.runtime.quarantined_targets[quarantine_key] = (
                "Timed out without guaranteed cancellation; manual verification required."
            )

        tool_reported_failure = isinstance(data, dict) and data.get("success") is False
        success = (not timed_out) and (err is None) and (not tool_reported_failure)
        final_error = err or (data.get("error") if tool_reported_failure else None)
        source = (data or {}).get("source", spec.adapter_name)

        result = ToolExecutionResult(
            tool_name=tool_name,
            adapter=spec.adapter_name,
            mode=self.mode,
            source=source,
            success=success,
            data=data or {},
            error=final_error,
            latency_ms=latency_ms,
            timed_out=timed_out,
            cancellation_guaranteed=cancel_guaranteed,
            uncertain_mutation=uncertain_mutation,
            idempotency_key=eff_key,
            cached_idempotent=False,
        )

        if eff_key and success:
            with self.runtime.lock:
                self.runtime.idempotency_cache[eff_key] = result

        audit = ToolAuditRecord(
            agent_role=agent_role,
            tool_name=tool_name,
            adapter=spec.adapter_name,
            mode=self.mode,
            arguments=validated_args,
            allowed=True,
            policy_reason="permitted",
            success=success,
            timed_out=timed_out,
            cancellation_guaranteed=cancel_guaranteed,
            uncertain_mutation=uncertain_mutation,
            latency_ms=latency_ms,
            idempotency_key=eff_key,
            error=final_error,
        )
        with self.runtime.lock:
            self.runtime.audit_log.append(audit)
        logger.debug("tool_audit=%s", audit.model_dump_json())
        return result


def resolve_demo_service_urls_from_env() -> dict[str, str]:
    """Read allowlisted demo-ecommerce service URLs from environment variables."""
    urls: dict[str, str] = {}
    raw_json = os.environ.get("DEMO_SERVICE_URLS_JSON")
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                urls.update({str(k): str(v) for k, v in parsed.items() if v})
        except Exception:
            pass
    env_map = {
        "api-gateway": "API_GATEWAY_URL",
        "order-service": "ORDER_SERVICE_URL",
        "payment-service": "PAYMENT_SERVICE_URL",
        "inventory-service": "INVENTORY_SERVICE_URL",
    }
    for svc, var in env_map.items():
        val = os.environ.get(var)
        if val:
            urls[svc] = val
    return urls


def create_adapter_bundle_from_env(
    *,
    mode: AdapterMode = "integration",
    sim_context: Optional[SimulationContext] = None,
    run_id: str = "default",
    **overrides: Any,
) -> AdapterBundle:
    """Construct an `AdapterBundle` populated from standard environment variables."""
    kwargs: dict[str, Any] = {
        "prometheus_url": os.environ.get("PROMETHEUS_URL") or None,
        "prometheus_token": os.environ.get("PROMETHEUS_TOKEN") or None,
        "loki_url": os.environ.get("LOKI_URL") or None,
        "loki_token": os.environ.get("LOKI_TOKEN") or None,
        "loki_org_id": os.environ.get("LOKI_ORG_ID") or None,
        "grafana_url": os.environ.get("GRAFANA_URL") or None,
        "grafana_token": os.environ.get("GRAFANA_API_TOKEN") or None,
        "otel_url": os.environ.get("OTEL_QUERY_URL") or None,
        "otel_token": os.environ.get("OTEL_TOKEN") or None,
        "kubeconfig_path": os.environ.get("KUBECONFIG") or None,
        "deployments_url": os.environ.get("DEPLOYMENTS_API_URL") or None,
        "deployments_token": os.environ.get("DEPLOYMENTS_API_TOKEN") or None,
        "oncall_webhook_url": os.environ.get("ONCALL_WEBHOOK_URL") or None,
        "oncall_token": os.environ.get("ONCALL_TOKEN") or None,
        "demo_service_urls": resolve_demo_service_urls_from_env(),
        "demo_control_token": os.environ.get("DEMO_CONTROL_TOKEN") or None,
        "require_auth": os.environ.get("ADAPTER_REQUIRE_AUTH", "false").lower() == "true",
    }
    kwargs.update({k: v for k, v in overrides.items() if v is not None})
    return AdapterBundle(mode=mode, sim_context=sim_context, run_id=run_id, **kwargs)


def create_adapter_bundle(
    mode: AdapterMode = "simulation",
    sim_context: Optional[SimulationContext] = None,
    run_id: str = "default",
    **kwargs: Any,
) -> AdapterBundle:
    return AdapterBundle(mode=mode, sim_context=sim_context, run_id=run_id, **kwargs)
