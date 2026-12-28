"""
adapters/infrastructure.py
--------------------------
Infrastructure & operational tool adapters (`simulation` vs `integration`):
- KubernetesAdapter: pod inspection, deployment inspection, pod logs,
  controlled restart, deployment scaling, controlled rollback
- DeploymentHistoryAdapter: recent deployment & config-change queries
- NotificationAdapter: human on-call escalation (`page_oncall`)

All mutating operations check `ExecutionDeadline.check_cancelled()` /
`mark_committed()` prior to applying side effects so timed-out operations do
not silently apply changes in the background.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlencode

from pydantic import BaseModel, Field

from adapters.base import (
    BaseToolAdapter,
    ExecutionDeadline,
    IntegrationNotConfiguredError,
    build_auth_headers,
    http_get_json,
    http_request_json,
    sanitize_payload,
    validate_http_url,
)
from schemas import MAX_SCALE_REPLICAS, MIN_SCALE_REPLICAS
from tools import SimulationContext


# ---------------------------------------------------------------------
# Typed Input Schemas
# ---------------------------------------------------------------------

class InspectPodsInput(BaseModel):
    service: str = Field(min_length=1)
    namespace: str = Field(default="default", min_length=1)


class InspectDeploymentInput(BaseModel):
    service: str = Field(min_length=1)
    namespace: str = Field(default="default", min_length=1)


class GetPodLogsInput(BaseModel):
    service: str = Field(min_length=1)
    pod_name: Optional[str] = None
    namespace: str = Field(default="default", min_length=1)
    tail_lines: int = Field(default=50, ge=1, le=500)


class RestartServiceInput(BaseModel):
    service: str = Field(min_length=1)
    namespace: str = Field(default="default", min_length=1)


class ScaleServiceInput(BaseModel):
    service: str = Field(min_length=1)
    replicas: int = Field(ge=MIN_SCALE_REPLICAS, le=MAX_SCALE_REPLICAS)
    namespace: str = Field(default="default", min_length=1)


class RollbackDeploymentInput(BaseModel):
    service: str = Field(min_length=1)
    to_version: Optional[str] = None
    namespace: str = Field(default="default", min_length=1)


class DeploymentHistoryInput(BaseModel):
    service: str = Field(min_length=1)
    hours: int = Field(default=24, ge=1, le=168)


class PageOncallInput(BaseModel):
    service: str = Field(min_length=1)
    severity: str = Field(min_length=1)
    summary: str = Field(min_length=1)


class InspectDemoServiceInput(BaseModel):
    service: str = Field(min_length=1)


class DisableFaultInput(BaseModel):
    service: str = Field(min_length=1)
    fault_type: Optional[str] = None
    reason: str = Field(default="Policy-approved automated remediation", max_length=256)


class RestoreServiceInput(BaseModel):
    service: str = Field(min_length=1)
    reason: str = Field(default="Policy-approved service state restore", max_length=256)


# ---------------------------------------------------------------------
# Kubernetes Adapter
# ---------------------------------------------------------------------

@dataclass
class KubernetesAdapter(BaseToolAdapter):
    name: str = "kubernetes"
    kubeconfig_path: Optional[str] = None
    in_cluster: bool = False
    default_namespace: str = "default"

    def _get_k8s_clients(self):
        if not self.in_cluster and not self.kubeconfig_path:
            raise IntegrationNotConfiguredError(
                "Kubernetes integration mode requires explicit kubeconfig_path or in_cluster=True."
            )
        try:
            from kubernetes import client, config  # type: ignore
        except ImportError as exc:
            raise IntegrationNotConfiguredError(
                "Integration mode requires the 'kubernetes' Python package (`pip install kubernetes`)."
            ) from exc

        try:
            if self.in_cluster:
                config.load_incluster_config()
            else:
                config.load_kube_config(config_file=self.kubeconfig_path)
        except Exception as exc:
            raise IntegrationNotConfiguredError(f"Failed to load Kubernetes configuration: {exc}") from exc

        return client.CoreV1Api(), client.AppsV1Api()

    def inspect_pods(
        self,
        params: InspectPodsInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            core_api, _ = self._get_k8s_clients()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            pods = core_api.list_namespaced_pod(
                namespace=params.namespace,
                label_selector=f"app={params.service}",
                _request_timeout=timeout,
            )
            items = [
                {
                    "name": p.metadata.name,
                    "phase": p.status.phase,
                    "restarts": sum(cs.restart_count for cs in (p.status.container_statuses or [])),
                }
                for p in pods.items
            ]
            return {
                "service": params.service,
                "namespace": params.namespace,
                "pods": items,
                "mode": "integration",
                "source": "kubernetes",
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 70, cancel_event=cancel)
        pod_state = {
            "checkout-api": [{"name": "checkout-api-7f8b-1", "phase": "Running", "restarts": 0}],
            "payments-worker": [{"name": "payments-worker-5d4c-1", "phase": "CrashLoopBackOff", "restarts": 4, "reason": "OOMKilled"}],
            "notification-service": [{"name": "notification-service-9a21-1", "phase": "Running", "restarts": 2}],
        }
        return {
            "service": params.service,
            "namespace": params.namespace,
            "pods": pod_state.get(params.service, [{"name": f"{params.service}-0", "phase": "Running", "restarts": 0}]),
            "mode": "simulation",
            "source": "k8s-sim",
        }

    def inspect_deployment(
        self,
        params: InspectDeploymentInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            _, apps_api = self._get_k8s_clients()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            dep = apps_api.read_namespaced_deployment(
                name=params.service,
                namespace=params.namespace,
                _request_timeout=timeout,
            )
            return {
                "service": params.service,
                "namespace": params.namespace,
                "replicas": dep.spec.replicas,
                "ready_replicas": dep.status.ready_replicas or 0,
                "image": dep.spec.template.spec.containers[0].image if dep.spec.template.spec.containers else None,
                "mode": "integration",
                "source": "kubernetes",
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 70, cancel_event=cancel)
        return {
            "service": params.service,
            "namespace": params.namespace,
            "replicas": 2,
            "ready_replicas": 1 if params.service == "payments-worker" else 2,
            "image": f"ghcr.io/acme/{params.service}:v2.14.3",
            "mode": "simulation",
            "source": "k8s-sim",
        }

    def get_pod_logs(
        self,
        params: GetPodLogsInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            core_api, _ = self._get_k8s_clients()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            pod_name = params.pod_name
            if not pod_name:
                pods = core_api.list_namespaced_pod(
                    namespace=params.namespace,
                    label_selector=f"app={params.service}",
                    _request_timeout=timeout,
                )
                if not pods.items:
                    return {"service": params.service, "logs": [], "mode": "integration", "source": "kubernetes"}
                pod_name = pods.items[0].metadata.name
            raw = core_api.read_namespaced_pod_log(
                name=pod_name,
                namespace=params.namespace,
                tail_lines=params.tail_lines,
                _request_timeout=timeout,
            )
            return sanitize_payload(
                {
                    "service": params.service,
                    "pod_name": pod_name,
                    "logs": raw.splitlines()[-params.tail_lines :],
                    "mode": "integration",
                    "source": "kubernetes",
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 70, cancel_event=cancel)
        return sanitize_payload(
            {
                "service": params.service,
                "pod_name": params.pod_name or f"{params.service}-0",
                "logs": list(sim_ctx.canned_logs.get(params.service, [])),
                "mode": "simulation",
                "source": "k8s-sim",
            }
        )

    def restart_service(
        self,
        params: RestartServiceInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            _, apps_api = self._get_k8s_clients()
            if deadline:
                deadline.mark_committed()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            patch = {
                "spec": {
                    "template": {
                        "metadata": {
                            "annotations": {
                                "kubectl.kubernetes.io/restartedAt": datetime.now(timezone.utc).isoformat()
                            }
                        }
                    }
                }
            }
            apps_api.patch_namespaced_deployment(
                name=params.service,
                namespace=params.namespace,
                body=patch,
                _request_timeout=timeout,
            )
            return {
                "service": params.service,
                "namespace": params.namespace,
                "success": True,
                "mode": "integration",
                "source": "kubernetes",
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        latency = sim_ctx.maybe_sleep(100, 300, cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        if sim_ctx.should_fail("restart_service"):
            return {
                "service": params.service,
                "success": False,
                "error": "OrchestratorTimeoutError: rollout status check timed out",
                "latency_ms": latency,
                "mode": "simulation",
                "source": "k8s-sim",
            }
        sim_ctx.apply_remediation(params.service, "restart_service", factor=0.4, cancel_event=cancel)
        return {
            "service": params.service,
            "success": True,
            "latency_ms": latency,
            "mode": "simulation",
            "source": "k8s-sim",
        }

    def scale_service(
        self,
        params: ScaleServiceInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            _, apps_api = self._get_k8s_clients()
            if deadline:
                deadline.mark_committed()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            apps_api.patch_namespaced_deployment_scale(
                name=params.service,
                namespace=params.namespace,
                body={"spec": {"replicas": params.replicas}},
                _request_timeout=timeout,
            )
            return {
                "service": params.service,
                "namespace": params.namespace,
                "replicas": params.replicas,
                "success": True,
                "mode": "integration",
                "source": "kubernetes",
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        latency = sim_ctx.maybe_sleep(cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        if sim_ctx.should_fail("scale_service"):
            return {
                "service": params.service,
                "replicas": params.replicas,
                "success": False,
                "error": "SchedulerCapacityError: insufficient nodes for requested replicas",
                "latency_ms": latency,
                "mode": "simulation",
                "source": "k8s-sim",
            }
        sim_ctx.apply_remediation(params.service, "scale_service", factor=0.55, cancel_event=cancel)
        return {
            "service": params.service,
            "replicas": params.replicas,
            "success": True,
            "latency_ms": latency,
            "mode": "simulation",
            "source": "k8s-sim",
        }

    def rollback_deployment(
        self,
        params: RollbackDeploymentInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            raise IntegrationNotConfiguredError(
                "Controlled Kubernetes rollback requires Argo/Flux/Helm revision controller configuration."
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        latency = sim_ctx.maybe_sleep(150, 350, cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        if sim_ctx.should_fail("rollback_deployment"):
            return {
                "service": params.service,
                "rolled_back_to": params.to_version or "previous-stable",
                "success": False,
                "error": "DeploymentLockError: concurrent rollout in progress",
                "latency_ms": latency,
                "mode": "simulation",
                "source": "k8s-sim",
            }
        sim_ctx.apply_remediation(params.service, "rollback_deployment", factor=0.35, cancel_event=cancel)
        return {
            "service": params.service,
            "rolled_back_to": params.to_version or "previous-stable",
            "success": True,
            "latency_ms": latency,
            "mode": "simulation",
            "source": "k8s-sim",
        }


# ---------------------------------------------------------------------
# Deployment History Adapter
# ---------------------------------------------------------------------

@dataclass
class DeploymentHistoryAdapter(BaseToolAdapter):
    name: str = "deployments"
    base_url: Optional[str] = None
    api_token: Optional[str] = None

    def get_recent_deployments(
        self,
        params: DeploymentHistoryInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.base_url:
                raise IntegrationNotConfiguredError(
                    "DEPLOYMENTS_API_URL is not configured for integration mode."
                )
            base = validate_http_url(self.base_url, "DEPLOYMENTS_API_URL")
            headers = build_auth_headers(bearer_token=self.api_token)
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            url = f"{base}/deployments?{urlencode({'service': params.service, 'hours': params.hours})}"
            payload = http_get_json(url, headers=headers, timeout_s=timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "hours": params.hours,
                    "recent_deployments": payload.get("deployments", []),
                    "mode": "integration",
                    "source": "deployments",
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(15, 50, cancel_event=cancel)
        canned_deploys = {
            "checkout-api": [{"version": "v4.2.0", "deployed_hours_ago": 36, "author": "ci-bot"}],
            "payments-worker": [{"version": "v1.18.2", "deployed_hours_ago": 72, "author": "ci-bot"}],
            "notification-service": [{"version": "v2.14.3", "deployed_hours_ago": 0.3, "author": "release-pipeline"}],
        }
        return {
            "service": params.service,
            "hours": params.hours,
            "recent_deployments": canned_deploys.get(params.service, []),
            "mode": "simulation",
            "source": "deployments-sim",
        }


# ---------------------------------------------------------------------
# Notification / Escalation Adapter
# ---------------------------------------------------------------------

@dataclass
class NotificationAdapter(BaseToolAdapter):
    name: str = "oncall"
    webhook_url: Optional[str] = None
    auth_token: Optional[str] = None

    def page_oncall(
        self,
        params: PageOncallInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            if not self.webhook_url:
                raise IntegrationNotConfiguredError("ONCALL_WEBHOOK_URL is not configured for integration mode.")
            url = validate_http_url(self.webhook_url, "ONCALL_WEBHOOK_URL")
            headers = build_auth_headers(bearer_token=self.auth_token)
            if deadline:
                deadline.mark_committed()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            resp = http_request_json(
                url,
                method="POST",
                headers=headers,
                body=params.model_dump(),
                timeout_s=timeout,
            )
            return {
                "service": params.service,
                "paged": True,
                "severity": params.severity,
                "summary": params.summary,
                "response": resp,
                "success": True,
                "mode": "integration",
                "source": "oncall-webhook",
            }

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(20, 80, cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        sim_ctx.call_counts["page_oncall"] = sim_ctx.call_counts.get("page_oncall", 0) + 1
        return {
            "service": params.service,
            "paged": True,
            "severity": params.severity,
            "summary": params.summary,
            "success": True,
            "mode": "simulation",
            "source": "oncall-sim",
        }


# ---------------------------------------------------------------------
# Demo Microservice Platform Adapter (Safe Application-Level Actions)
# ---------------------------------------------------------------------

@dataclass
class DemoPlatformAdapter(BaseToolAdapter):
    """
    Allowlisted HTTP control & health-inspection adapter targeting ONLY the
    local `demo-ecommerce` services. Never runs arbitrary shell/Docker commands
    and never falls back to simulation when `mode="integration"`.
    """

    name: str = "demo_platform"
    service_urls: Optional[dict[str, str]] = None
    control_token: Optional[str] = None

    def _service_base(self, service: str) -> str:
        urls = self.service_urls or {}
        raw = urls.get(service)
        if not raw:
            raise IntegrationNotConfiguredError(
                f"Service '{service}' is not registered in DEMO_SERVICE_URLS_JSON / service URLs."
            )
        return validate_http_url(raw, f"DEMO_SERVICE_URL[{service}]")

    def inspect_demo_service(
        self,
        params: InspectDemoServiceInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            base = self._service_base(params.service)
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            observed_at = datetime.now(timezone.utc).isoformat()
            health_payload = http_get_json(f"{base}/health", timeout_s=timeout)
            faults_payload = http_get_json(f"{base}/admin/faults", timeout_s=timeout)
            telemetry_payload = http_get_json(f"{base}/admin/telemetry", timeout_s=timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "health": health_payload,
                    "active_faults": faults_payload.get("active_faults", []),
                    "faults": faults_payload.get("faults", {}),
                    "telemetry": telemetry_payload,
                    "mode": "integration",
                    "source": "demo-service-http",
                    "evidence_source": "demo-service-http",
                    "query": f"GET {base}/health + /admin/faults + /admin/telemetry",
                    "observed_at": observed_at,
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        sim_ctx.maybe_sleep(10, 30, cancel_event=cancel)
        return {
            "service": params.service,
            "health": {"status": "ok", "service": params.service, "active_faults": []},
            "active_faults": [],
            "faults": {},
            "telemetry": {"service": params.service, "mode": "simulation"},
            "mode": "simulation",
            "source": "demo-platform-sim",
        }

    def _post_remediation_canary(self, service: str, base: str, timeout_s: float) -> dict[str, Any]:
        """Execute a real read-only HTTP canary against the target service after remediation."""
        probe_paths = {
            "api-gateway": "/inventory",
            "order-service": "/orders?limit=1",
            "payment-service": "/payments/probe",
            "inventory-service": "/inventory",
        }
        path = probe_paths.get(service, "/health")
        try:
            probe_data = http_get_json(f"{base}{path}", timeout_s=min(timeout_s, 3.0))
            return {"path": path, "ok": True, "sample": probe_data}
        except Exception as exc:
            return {"path": path, "ok": False, "error": str(exc)}

    def disable_fault(
        self,
        params: DisableFaultInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            base = self._service_base(params.service)
            headers = build_auth_headers(bearer_token=self.control_token)
            if deadline:
                deadline.mark_committed()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            resp = http_request_json(
                f"{base}/admin/faults/disable",
                method="POST",
                headers=headers,
                body={"fault_type": params.fault_type, "reason": params.reason},
                timeout_s=timeout,
            )
            canary = self._post_remediation_canary(params.service, base, timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "fault_type": params.fault_type,
                    "active_faults": resp.get("active_faults", []),
                    "canary_probe": canary,
                    "success": True,
                    "mode": "integration",
                    "source": "demo-service-http",
                    "evidence_source": "demo-service-http",
                    "query": f"POST {base}/admin/faults/disable",
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        latency = sim_ctx.maybe_sleep(40, 120, cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        sim_ctx.apply_remediation(params.service, "disable_fault", factor=0.35, cancel_event=cancel)
        return {
            "service": params.service,
            "fault_type": params.fault_type,
            "active_faults": [],
            "success": True,
            "latency_ms": latency,
            "mode": "simulation",
            "source": "demo-platform-sim",
        }

    def restore_service_state(
        self,
        params: RestoreServiceInput,
        sim_ctx: Optional[SimulationContext],
        *,
        deadline: Optional[ExecutionDeadline] = None,
    ) -> dict[str, Any]:
        if self.mode == "integration":
            base = self._service_base(params.service)
            headers = build_auth_headers(bearer_token=self.control_token)
            if deadline:
                deadline.mark_committed()
            timeout = deadline.remaining_seconds() if deadline else self.timeout_s
            resp = http_request_json(
                f"{base}/admin/faults/reset",
                method="POST",
                headers=headers,
                body={},
                timeout_s=timeout,
            )
            canary = self._post_remediation_canary(params.service, base, timeout)
            return sanitize_payload(
                {
                    "service": params.service,
                    "active_faults": resp.get("active_faults", []),
                    "canary_probe": canary,
                    "success": True,
                    "mode": "integration",
                    "source": "demo-service-http",
                    "evidence_source": "demo-service-http",
                    "query": f"POST {base}/admin/faults/reset",
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                }
            )

        assert sim_ctx is not None
        cancel = deadline.cancel_event if deadline else None
        latency = sim_ctx.maybe_sleep(40, 120, cancel_event=cancel)
        if deadline:
            deadline.mark_committed()
        sim_ctx.apply_remediation(params.service, "restore_service_state", factor=0.35, cancel_event=cancel)
        return {
            "service": params.service,
            "active_faults": [],
            "success": True,
            "latency_ms": latency,
            "mode": "simulation",
            "source": "demo-platform-sim",
        }
