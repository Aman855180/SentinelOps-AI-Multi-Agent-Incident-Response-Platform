"""
llm_client.py
-------------
Unified LLM backend abstraction with Pydantic schema validation and centralized
prompt consumption from `prompts.py`.

Backends:
- `MockLLMClient`: deterministic rule-based stand-in (zero API keys needed).
- `AnthropicLLMClient`: Claude backend via `anthropic` SDK.
- `OpenAICompatibleClient`: GPT-4.1 (`api.openai.com`) or Qwen3-32B-Instruct
  (any OpenAI-compatible endpoint).
"""

from __future__ import annotations

import os
from typing import Any, Optional
import warnings

import prompts
from schemas import (
    DecisionOutput,
    DiagnosisOutput,
    Hypothesis,
    MonitorOutput,
    ReflectionOutput,
    validate_model_json,
)


def _validate_diagnosis_payload(raw_text: str) -> dict[str, Any]:
    try:
        parsed = validate_model_json(raw_text, DiagnosisOutput)
        out = parsed.model_dump()
        out["validation_failed"] = False
        return out
    except Exception as exc:
        return {
            "hypothesis": (raw_text or "").strip() or "Unparseable diagnosis output",
            "confidence": 0.0,
            "reasoning": f"Schema validation failed ({exc}); falling back to low-confidence escalation.",
            "evidence_refs": [],
            "category": "unknown",
            "validation_failed": True,
            "validation_error": str(exc),
        }


def _validate_decision_payload(raw_text: str, service: str, severity: str) -> dict[str, Any]:
    try:
        parsed = validate_model_json(raw_text, DecisionOutput)
        out = parsed.model_dump()
        out["validation_failed"] = False
        return out
    except Exception as exc:
        return {
            "action": "page_oncall",
            "arguments": {
                "service": service,
                "severity": severity,
                "summary": "Fallback escalation: model decision failed schema validation.",
            },
            "reasoning": f"Fallback to escalation because model output failed validation: {exc}",
            "confidence": 0.0,
            "validation_failed": True,
            "validation_error": str(exc),
        }


def _validate_monitor_payload(raw_text: str, default_severity: str = "medium") -> dict[str, Any]:
    try:
        parsed = validate_model_json(raw_text, MonitorOutput)
        out = parsed.model_dump()
        out["validation_failed"] = False
        return out
    except Exception as exc:
        text = (raw_text or "").strip()
        return {
            "is_genuine": True,
            "severity": default_severity if default_severity in ("low", "medium", "high", "critical") else "medium",
            "reasoning": text or f"Monitor output failed schema validation ({exc}); treating as genuine.",
            "decision": text or "Proceeding to diagnosis (unstructured monitor fallback).",
            "validation_failed": True,
            "validation_error": str(exc),
        }


def _validate_reflection_payload(raw_text: str) -> dict[str, Any]:
    try:
        parsed = validate_model_json(raw_text, ReflectionOutput)
        out = parsed.model_dump()
        out["validation_failed"] = False
        return out
    except Exception as exc:
        return {
            "approved": False,
            "critique": f"Reflection output failed validation ({exc}); flagging for escalation.",
            "unsupported_assumptions": ["unparseable_reflection_output"],
            "recommended_adjustments": "Escalate for human review.",
            "should_escalate": True,
            "validation_failed": True,
            "validation_error": str(exc),
        }


class BaseLLMClient:
    provider_name: str = "base"
    model_name: str = "unknown"

    def __init__(self) -> None:
        self._usage: dict[str, Any] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "calls": 0,
            "estimated_cost_usd": None,
        }

    def get_metadata(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "model": self.model_name,
            "is_mock": self.provider_name == "mock",
            "usage": self.get_usage(),
        }

    def reset_usage(self) -> None:
        self._usage = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "calls": 0,
            "estimated_cost_usd": None,
        }

    def get_usage(self) -> dict[str, Any]:
        usage = getattr(self, "_usage", None)
        if usage is None:
            return {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "calls": 0,
                "estimated_cost_usd": None,
            }
        return dict(usage)

    def complete(self, system: str, user: str, task: str) -> dict[str, Any]:
        raise NotImplementedError

    def monitor(self, alert: dict[str, Any]) -> dict[str, Any]:
        system, user = prompts.build_monitor_messages(alert)
        return self.complete(system=system, user=user, task="monitor")

    def diagnose(
        self,
        alert: dict[str, Any],
        logs: Optional[dict[str, Any]],
        metrics: Optional[dict[str, Any]],
        dependencies: Optional[dict[str, Any]],
        previous_attempts: Optional[list[dict[str, Any]]] = None,
        memory: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def decide_action(
        self,
        diagnosis: dict[str, Any],
        severity: str,
        service: str = "unknown",
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def reflect(
        self,
        diagnosis: dict[str, Any],
        plan: dict[str, Any],
        findings: Optional[dict[str, Any]] = None,
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Default reflection pass checking for repeated failed actions or unsupported assumptions."""
        prior_actions = {a.get("action") for a in (previous_attempts or []) if a.get("action")}
        action = plan.get("action")
        if action in prior_actions and action != "page_oncall":
            return {
                "approved": False,
                "critique": f"Proposed action '{action}' already failed in a previous attempt.",
                "unsupported_assumptions": ["repeated_failed_remediation"],
                "recommended_adjustments": "Escalate via page_oncall or choose a distinct remediation.",
                "should_escalate": True,
                "validation_failed": False,
            }
        return {
            "approved": True,
            "critique": "Remediation plan aligns with observed evidence and prior history.",
            "unsupported_assumptions": [],
            "recommended_adjustments": None,
            "should_escalate": False,
            "validation_failed": False,
        }

    def synthesize_report(self, trajectory: dict[str, Any]) -> str:
        raise NotImplementedError


class MockLLMClient(BaseLLMClient):
    """Deterministic, rule-based stand-in for an LLM. Validates outputs via Pydantic."""

    provider_name: str = "mock"
    model_name: str = "deterministic-rule-based"

    def complete(self, system: str, user: str, task: str) -> dict[str, Any]:
        model = MonitorOutput(
            is_genuine=True,
            severity="medium",
            reasoning="Alert crosses configured threshold and matches a known-service pattern; treating as genuine.",
            decision="Genuine incident. Proceeding to diagnosis.",
        )
        out = model.model_dump()
        out["validation_failed"] = False
        return out

    def monitor(self, alert: dict[str, Any]) -> dict[str, Any]:
        sev = alert.get("severity", "medium")
        if sev not in ("low", "medium", "high", "critical"):
            sev = "medium"
        metric = str(alert.get("metric", ""))
        is_genuine = float(alert.get("value", 1.0)) >= float(alert.get("threshold", 0.0))

        # Dynamic planning: choose only relevant investigators based on alert signal.
        plan = ["log_investigator", "metrics_investigator"]
        if "latency" in metric or "error" in metric or "queue" in metric:
            plan.append("dependency_investigator")
        if "error" in metric or "crash" in metric:
            plan.append("deployment_investigator")
        if sev in ("high", "critical"):
            plan.append("historical_investigator")

        urgency = {"critical": "immediate", "high": "high", "medium": "normal", "low": "low"}[sev]
        model = MonitorOutput(
            is_genuine=is_genuine,
            severity=sev,
            reasoning=(
                f"Metric {alert.get('metric')}={alert.get('value')} vs threshold {alert.get('threshold')}; "
                + ("treating as genuine incident." if is_genuine else "below threshold, monitoring closely.")
            ),
            decision="Genuine incident. Proceeding to diagnosis." if is_genuine else "Below threshold; verify via diagnosis.",
            impact_summary=f"Service '{alert.get('service')}' breaching '{metric}' ({alert.get('value')} vs {alert.get('threshold')}).",
            urgency=urgency,
            immediate_escalation=(sev == "critical"),
            investigation_plan=plan,
        )
        out = model.model_dump()
        out["validation_failed"] = False
        return out

    def diagnose(
        self,
        alert: dict[str, Any],
        logs: Optional[dict[str, Any]],
        metrics: Optional[dict[str, Any]],
        dependencies: Optional[dict[str, Any]],
        previous_attempts: Optional[list[dict[str, Any]]] = None,
        memory: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        error_lines = logs.get("error_lines", []) if logs else []
        deps = dependencies.get("dependencies", {}) if dependencies else {}
        degraded_deps = [k for k, v in deps.items() if v != "healthy"]
        evidence_refs: list[str] = []
        hypotheses: list[Hypothesis] = []
        contradictory: list[str] = []

        if metrics and "current_value" in metrics:
            src_lbl = metrics.get("evidence_source") or metrics.get("source") or "metric"
            evidence_refs.append(f"{src_lbl}:{metrics.get('metric')}={metrics.get('current_value')}")

        active_faults = list((dependencies or {}).get("active_faults") or [])
        if active_faults:
            for fname in active_faults:
                evidence_refs.append(f"fault:{fname}")

        if logs and logs.get("evidence_source") == "loki" and logs.get("query"):
            evidence_refs.append(f"loki:{logs.get('query')}")

        if previous_attempts:
            prior_actions = [a.get("action") for a in previous_attempts if a.get("action")]
            evidence_refs.append(f"prior_failed_attempts={prior_actions}")
            hyp = (
                f"Prior remediation ({', '.join(prior_actions)}) did not restore SLO for "
                f"{alert.get('service')}; deeper underlying fault requires human intervention."
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis=hyp,
                    category="unknown",
                    confidence=0.35,
                    supporting_evidence=list(evidence_refs),
                    contradictory_evidence=["Initial automated remediation failed post-condition verification"],
                )
            )
            model = DiagnosisOutput(
                hypothesis=hyp,
                confidence=0.35,
                reasoning=(
                    f"Reinvestigation after failed SLO verification following {prior_actions}. "
                    f"Current metric remains at {metrics.get('current_value') if metrics else 'unknown'} "
                    f"(threshold {alert.get('threshold')})."
                ),
                evidence_refs=evidence_refs,
                category="unknown",
                hypotheses=hypotheses,
                contradictory_evidence=["Prior remediation failed SLO verification"],
            )
            out = model.model_dump()
            out["validation_failed"] = False
            return out

        raw_payload = alert.get("raw_payload") or {}
        metric_val = float(alert.get("value", 0.0))
        threshold_val = float(alert.get("threshold", 0.0))
        live_metric_val = metrics.get("current_value") if metrics else None
        is_below_threshold = (
            metric_val >= threshold_val if alert.get("metric") == "service_up" else metric_val < threshold_val
        )
        live_is_healthy = (
            float(live_metric_val) >= threshold_val
            if (live_metric_val is not None and alert.get("metric") == "service_up")
            else (live_metric_val is not None and float(live_metric_val) <= threshold_val)
        )
        demo_fault_sigs = (
            "InjectedFault:",
            "PaymentProcessorLatency",
            "PaymentGateway500Error",
            "DatabaseConnectionTimeout",
            "DatabaseConnectionError",
            "SlowResponse",
            "ServiceUnavailableError",
        )
        has_demo_fault_log = any(any(sig in line for sig in demo_fault_sigs) for line in error_lines)

        if active_faults or (has_demo_fault_log and not live_is_healthy):
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            fault_desc = ", ".join(active_faults) if active_faults else "injected service fault"
            primary_hyp = (
                f"Active controlled fault ({fault_desc}) observed on {alert.get('service')} "
                f"causing {alert.get('metric')} anomaly."
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="injected_fault",
                    confidence=0.88,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.88,
                reasoning=(
                    f"Observed active fault state [{fault_desc}] and matching error/latency telemetry "
                    f"({alert.get('metric')}={live_metric_val or metric_val})."
                ),
                evidence_refs=evidence_refs,
                category="injected_fault",
                hypotheses=hypotheses,
            )
        elif is_below_threshold and not error_lines and not degraded_deps:
            primary_hyp = "False-positive alert: triggering metric is within configured SLO threshold and logs are clean."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="false_positive",
                    confidence=0.85,
                    supporting_evidence=[f"alert:{alert['metric']}={metric_val}<={threshold_val}"],
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.45,  # Low automation confidence triggers safe review/escalation rather than mutation.
                reasoning="Observed metric is below threshold with zero error signatures; likely noisy alert.",
                evidence_refs=evidence_refs + [f"alert:{alert['metric']}={metric_val}<={threshold_val}"],
                category="false_positive",
                hypotheses=hypotheses,
            )
        elif raw_payload.get("simulate_deploy_regression") or any("DeployRegression" in line for line in error_lines):
            version = str(raw_payload.get("deploy_version") or "v2.14.3")
            evidence_refs.append(f"deploy:{version}")
            primary_hyp = f"Recent deployment {version} introduced an application regression."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="deployment_regression",
                    confidence=0.88,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.88,
                reasoning=f"Error spike correlates directly with recent deployment {version}.",
                evidence_refs=evidence_refs,
                category="deployment_regression",
                hypotheses=hypotheses,
            )
        elif error_lines and live_is_healthy:
            # Conflicting evidence: error logs present, yet live metric is already healthy.
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:2]])
            contradictory.append(f"Live metric {alert['metric']}={live_metric_val} is below threshold {threshold_val}")
            primary_hyp = "Conflicting investigation evidence: error logs exist while live telemetry reports healthy."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="conflicting",
                    confidence=0.4,
                    supporting_evidence=list(evidence_refs),
                    contradictory_evidence=list(contradictory),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.4,
                reasoning="Logs report errors, but live metrics contradict an active breach; escalating for verification.",
                evidence_refs=evidence_refs,
                category="conflicting",
                hypotheses=hypotheses,
                contradictory_evidence=contradictory,
            )
        elif degraded_deps:
            evidence_refs.extend([f"dep:{d}=degraded" for d in degraded_deps])
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            primary_hyp = f"Upstream dependency degradation ({', '.join(degraded_deps)}) is the likely root cause."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="dependency",
                    confidence=0.75,
                    supporting_evidence=list(evidence_refs),
                    contradictory_evidence=[],
                )
            )
            hypotheses.append(
                Hypothesis(
                    hypothesis="Local application connection pool misconfiguration.",
                    category="application_error",
                    confidence=0.25,
                    supporting_evidence=[f"log:{line[:80]}" for line in error_lines[:1]],
                    contradictory_evidence=[f"Upstream {degraded_deps} independently reports degraded"],
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.75,
                reasoning=(
                    f"Logs show {len(error_lines)} matching error signature(s); "
                    f"dependency check flags {degraded_deps} as degraded, which correlates "
                    f"with the elevated '{alert['metric']}' metric."
                ),
                evidence_refs=evidence_refs,
                category="dependency",
                hypotheses=hypotheses,
            )
        elif any("OOM" in line for line in error_lines):
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            primary_hyp = "Resource exhaustion (OOMKilled) — container memory limit too low for current load."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="oom",
                    confidence=0.8,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.8,
                reasoning="Log line explicitly reports OOMKilled; no dependency degradation observed.",
                evidence_refs=evidence_refs,
                category="oom",
                hypotheses=hypotheses,
            )
        elif any("CPU" in line or "ThreadPoolExhausted" in line for line in error_lines):
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            primary_hyp = "CPU saturation under high request load — scaling out replicas is recommended."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="cpu_saturation",
                    confidence=0.78,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.78,
                reasoning="Logs and metrics confirm CPU saturation without dependency failure.",
                evidence_refs=evidence_refs,
                category="cpu_saturation",
                hypotheses=hypotheses,
            )
        elif any("QueueBacklog" in line or "ConsumerLag" in line for line in error_lines):
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            primary_hyp = "Worker queue backlog / consumer lag — scaling worker replicas to drain queue."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="queue_backlog",
                    confidence=0.76,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.76,
                reasoning="Consumer lag signatures observed alongside elevated queue depth.",
                evidence_refs=evidence_refs,
                category="queue_backlog",
                hypotheses=hypotheses,
            )
        elif error_lines:
            evidence_refs.extend([f"log:{line[:80]}" for line in error_lines[:3]])
            primary_hyp = "Application-level error surfaced in logs; restarting is the standard first remediation."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="application_error",
                    confidence=0.6,
                    supporting_evidence=list(evidence_refs),
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.6,
                reasoning=(
                    f"Errors present ({error_lines[0]}) matching a known transient-fault pattern; "
                    "no dependency degradation observed."
                ),
                evidence_refs=evidence_refs,
                category="application_error",
                hypotheses=hypotheses,
            )
        else:
            primary_hyp = "No strong evidence found; likely a transient spike or false-positive alert."
            hypotheses.append(
                Hypothesis(
                    hypothesis=primary_hyp,
                    category="transient",
                    confidence=0.3,
                    supporting_evidence=list(evidence_refs),
                    contradictory_evidence=["No error signatures found in logs"],
                )
            )
            model = DiagnosisOutput(
                hypothesis=primary_hyp,
                confidence=0.3,
                reasoning="No matching error signatures and all dependencies report healthy.",
                evidence_refs=evidence_refs,
                category="transient",
                hypotheses=hypotheses,
                contradictory_evidence=contradictory,
            )

        out = model.model_dump()
        out["validation_failed"] = False
        return out

    def decide_action(
        self,
        diagnosis: dict[str, Any],
        severity: str,
        service: str = "unknown",
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        confidence = float(diagnosis.get("confidence", 0.0))
        hypothesis = diagnosis.get("hypothesis", "")
        prior_actions = {a.get("action") for a in (previous_attempts or []) if a.get("action")}

        if severity == "critical" or confidence < 0.5:
            model = DecisionOutput(
                action="page_oncall",
                arguments={
                    "service": service,
                    "severity": severity,
                    "summary": f"Low-confidence or critical incident: {hypothesis}",
                },
                reasoning="Policy requires human escalation for critical severity or low-confidence diagnosis.",
                confidence=confidence,
            )
        elif diagnosis.get("category") == "injected_fault" and "disable_fault" not in prior_actions:
            refs = [str(r) for r in (diagnosis.get("evidence_refs") or [])]
            detected_faults = [r.split("fault:", 1)[1] for r in refs if r.startswith("fault:")]
            if detected_faults and len(detected_faults) == 1 and detected_faults[0] in (
                "high_latency",
                "error_500",
                "unavailable",
                "db_degradation",
                "slow_response",
                "load_spike",
            ):
                model = DecisionOutput(
                    action="disable_fault",
                    arguments={"service": service, "fault_type": detected_faults[0]},
                    reasoning=f"Confirmed active fault '{detected_faults[0]}'; proposing safe fault disablement.",
                    confidence=confidence,
                )
            else:
                model = DecisionOutput(
                    action="restore_service_state",
                    arguments={"service": service},
                    reasoning="Confirmed active fault conditions on demo service; proposing full safe state restore.",
                    confidence=confidence,
                )
        elif "dependency" in hypothesis.lower():
            model = DecisionOutput(
                action="page_oncall",
                arguments={
                    "service": service,
                    "severity": severity,
                    "summary": f"Upstream dependency issue, outside blast radius of automated remediation: {hypothesis}",
                },
                reasoning="Dependency-caused incidents are not safely fixable by restarting/scaling the dependent service.",
                confidence=confidence,
            )
        elif ("deployment_regression" == diagnosis.get("category") or "deployment" in hypothesis.lower()) and "rollback_deployment" not in prior_actions:
            model = DecisionOutput(
                action="rollback_deployment",
                arguments={"service": service, "to_version": "previous-stable"},
                reasoning="Confirmed recent deployment regression; proposing controlled rollback.",
                confidence=confidence,
            )
        elif (
            "oom" in hypothesis.lower()
            or "resource exhaustion" in hypothesis.lower()
            or diagnosis.get("category") in ("cpu_saturation", "queue_backlog")
        ) and "scale_service" not in prior_actions:
            model = DecisionOutput(
                action="scale_service",
                arguments={"service": service, "replicas": 4},
                reasoning="Capacity/OOM/backlog saturation is best addressed by scaling out rather than bare restart.",
                confidence=confidence,
            )
        elif "restart_service" not in prior_actions:
            model = DecisionOutput(
                action="restart_service",
                arguments={"service": service},
                reasoning="Default least-disruptive remediation when no specific pattern is matched.",
                confidence=confidence,
            )
        else:
            model = DecisionOutput(
                action="page_oncall",
                arguments={
                    "service": service,
                    "severity": severity,
                    "summary": f"Prior automated action(s) {sorted(prior_actions)} failed to resolve incident.",
                },
                reasoning="Previous automated remediation already attempted; escalating per policy.",
                confidence=confidence,
            )

        out = model.model_dump()
        out["validation_failed"] = False
        return out

    def synthesize_report(self, trajectory: dict[str, Any]) -> str:
        alert = trajectory["alert"]
        diagnosis = trajectory.get("diagnosis") or {}
        lines = [
            f"# Incident Report — {alert['alert_id']}",
            "",
            f"**Service:** {alert['service']}  ",
            f"**Triggering metric:** {alert['metric']} = {alert['value']} (threshold {alert['threshold']})  ",
            f"**Severity:** {alert['severity']}  ",
            f"**Final status:** {trajectory['final_status']}",
        ]
        if trajectory.get("recovery_duration_ms") is not None:
            lines.append(f"**Duration:** {trajectory['recovery_duration_ms']:.1f} ms")
        lines += [
            "",
            "## Root Cause",
            diagnosis.get("hypothesis") or "Not determined.",
        ]
        if diagnosis.get("evidence_refs"):
            lines += ["", "### Supporting Evidence"]
            for ref in diagnosis["evidence_refs"]:
                lines.append(f"- {ref}")
        if trajectory.get("hypotheses"):
            lines += ["", "### Ranked Hypotheses"]
            for hyp in trajectory["hypotheses"]:
                lines.append(f"- ({hyp.get('confidence', 0):.2f}) {hyp.get('hypothesis')}")
        lines += ["", "## Actions Taken"]
        for d in trajectory["decisions"]:
            lines.append(f"- {d}")
        if trajectory.get("approval_history"):
            lines += ["", "## Approval Records"]
            for app_rec in trajectory["approval_history"]:
                lines.append(
                    f"- approver={app_rec.get('approver')} approved={app_rec.get('approved')} "
                    f"action={app_rec.get('action')} reason={app_rec.get('reason')}"
                )
        lines += [
            "",
            f"**Tool calls made:** {trajectory['tool_call_count']}  ",
            f"**Retries:** {trajectory['retry_count']}  ",
            f"**Remediation loops:** {trajectory.get('remediation_loops', 0)}",
            "",
            "## Verification",
            str(trajectory["verification_result"]),
        ]
        if trajectory.get("escalation_reason"):
            lines += ["", "## Escalation", trajectory["escalation_reason"]]
        if trajectory.get("lessons_learned"):
            lines += ["", "## Lessons Learned & Preventive Measures"]
            for lesson in trajectory["lessons_learned"]:
                lines.append(f"- {lesson}")
        return "\n".join(lines)


class AnthropicLLMClient(BaseLLMClient):
    """Real-model backend using Anthropic Messages API + `prompts.py` + Pydantic validation."""

    provider_name: str = "anthropic"

    def __init__(self, model: str = "claude-sonnet-4-6"):
        import anthropic  # noqa: F401

        super().__init__()
        self._client = anthropic.Anthropic()
        self._model = model
        self.model_name = model

    def _call(self, system: str, user: str) -> str:
        resp = self._client.messages.create(
            model=self._model,
            max_tokens=1000,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        usage = getattr(resp, "usage", None)
        if usage is not None:
            raw_in = getattr(usage, "input_tokens", 0)
            raw_out = getattr(usage, "output_tokens", 0)
            if isinstance(raw_in, int) and not isinstance(raw_in, bool):
                self._usage["prompt_tokens"] += raw_in
                self._usage["total_tokens"] += raw_in
            if isinstance(raw_out, int) and not isinstance(raw_out, bool):
                self._usage["completion_tokens"] += raw_out
                self._usage["total_tokens"] += raw_out
        self._usage["calls"] += 1
        return "".join(block.text for block in resp.content if block.type == "text")

    def complete(self, system: str, user: str, task: str) -> dict[str, Any]:
        text = self._call(system, user)
        if task == "monitor":
            return _validate_monitor_payload(text)
        return {"reasoning": text, "decision": text, "validation_failed": False}

    def diagnose(
        self,
        alert: dict[str, Any],
        logs: Optional[dict[str, Any]],
        metrics: Optional[dict[str, Any]],
        dependencies: Optional[dict[str, Any]],
        previous_attempts: Optional[list[dict[str, Any]]] = None,
        memory: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_diagnosis_messages(
            alert=alert,
            logs=logs,
            metrics=metrics,
            dependencies=dependencies,
            previous_attempts=previous_attempts,
            memory=memory,
        )
        text = self._call(system, user)
        return _validate_diagnosis_payload(text)

    def decide_action(
        self,
        diagnosis: dict[str, Any],
        severity: str,
        service: str = "unknown",
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_decision_messages(
            diagnosis=diagnosis,
            severity=severity,
            service=service,
            previous_attempts=previous_attempts,
        )
        text = self._call(system, user)
        return _validate_decision_payload(text, service=service, severity=severity)

    def reflect(
        self,
        diagnosis: dict[str, Any],
        plan: dict[str, Any],
        findings: Optional[dict[str, Any]] = None,
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_reflection_messages(
            diagnosis=diagnosis,
            plan=plan,
            findings=findings,
            previous_attempts=previous_attempts,
        )
        text = self._call(system, user)
        return _validate_reflection_payload(text)

    def synthesize_report(self, trajectory: dict[str, Any]) -> str:
        system, user = prompts.build_report_messages(trajectory)
        return self._call(system, user)


class OpenAICompatibleClient(BaseLLMClient):
    """Shared OpenAI-Chat-Completions client for GPT-4.1, Qwen3-32B-Instruct, and Ollama."""

    def __init__(
        self,
        model: str,
        api_key_env: str,
        base_url: Optional[str] = None,
        default_api_key: Optional[str] = None,
        provider_name: Optional[str] = None,
    ):
        import httpx
        import openai  # noqa: F401

        super().__init__()
        api_key = os.environ.get(api_key_env) or default_api_key
        if not api_key:
            raise RuntimeError(f"{api_key_env} not set")
        if base_url and any(host in base_url for host in ("127.0.0.1", "localhost", "host.docker.internal", "ollama")):
            self._client = openai.OpenAI(
                api_key=api_key,
                base_url=base_url,
                max_retries=1,
                http_client=httpx.Client(trust_env=False, timeout=180.0),
            )
        else:
            self._client = openai.OpenAI(api_key=api_key, base_url=base_url)
        self._model = model
        self.model_name = model
        if provider_name:
            self.provider_name = provider_name
        elif api_key_env == "OLLAMA_API_KEY":
            self.provider_name = "ollama"
        elif api_key_env == "QWEN_API_KEY":
            self.provider_name = "qwen"
        else:
            self.provider_name = "openai"

    def _call(self, system: str, user: str, json_mode: bool = False) -> str:
        kwargs: dict[str, Any] = {}
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        max_tok = 650 if self.provider_name == "ollama" else 1000
        resp = self._client.chat.completions.create(
            model=self._model,
            max_tokens=max_tok,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            **kwargs,
        )
        usage = getattr(resp, "usage", None)
        if usage is not None:
            pt = getattr(usage, "prompt_tokens", 0)
            ct = getattr(usage, "completion_tokens", 0)
            if isinstance(pt, int) and not isinstance(pt, bool):
                self._usage["prompt_tokens"] += pt
                self._usage["total_tokens"] += pt
            if isinstance(ct, int) and not isinstance(ct, bool):
                self._usage["completion_tokens"] += ct
                self._usage["total_tokens"] += ct
        self._usage["calls"] += 1
        return resp.choices[0].message.content or ""

    def complete(self, system: str, user: str, task: str) -> dict[str, Any]:
        if task == "monitor":
            text = self._call(system, user, json_mode=True)
            return _validate_monitor_payload(text)
        text = self._call(system, user)
        return {"reasoning": text, "decision": text, "validation_failed": False}

    def diagnose(
        self,
        alert: dict[str, Any],
        logs: Optional[dict[str, Any]],
        metrics: Optional[dict[str, Any]],
        dependencies: Optional[dict[str, Any]],
        previous_attempts: Optional[list[dict[str, Any]]] = None,
        memory: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_diagnosis_messages(
            alert=alert,
            logs=logs,
            metrics=metrics,
            dependencies=dependencies,
            previous_attempts=previous_attempts,
            memory=memory,
        )
        text = self._call(system, user, json_mode=True)
        return _validate_diagnosis_payload(text)

    def decide_action(
        self,
        diagnosis: dict[str, Any],
        severity: str,
        service: str = "unknown",
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_decision_messages(
            diagnosis=diagnosis,
            severity=severity,
            service=service,
            previous_attempts=previous_attempts,
        )
        text = self._call(system, user, json_mode=True)
        return _validate_decision_payload(text, service=service, severity=severity)

    def reflect(
        self,
        diagnosis: dict[str, Any],
        plan: dict[str, Any],
        findings: Optional[dict[str, Any]] = None,
        previous_attempts: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        system, user = prompts.build_reflection_messages(
            diagnosis=diagnosis,
            plan=plan,
            findings=findings,
            previous_attempts=previous_attempts,
        )
        text = self._call(system, user, json_mode=True)
        return _validate_reflection_payload(text)

    def synthesize_report(self, trajectory: dict[str, Any]) -> str:
        system, user = prompts.build_report_messages(trajectory)
        return self._call(system, user)


def get_openai_client() -> OpenAICompatibleClient:
    """GPT-4.1 via the standard OpenAI API. Requires OPENAI_API_KEY."""
    return OpenAICompatibleClient(model="gpt-4.1", api_key_env="OPENAI_API_KEY", provider_name="openai")


def get_qwen_client(base_url: Optional[str] = None) -> OpenAICompatibleClient:
    """Qwen3-32B-Instruct via any OpenAI-compatible host."""
    resolved_base_url = base_url or os.environ.get("QWEN_BASE_URL")
    if not resolved_base_url:
        raise RuntimeError("QWEN_BASE_URL not set and no base_url provided")
    return OpenAICompatibleClient(
        model="Qwen/Qwen3-32B-Instruct",
        api_key_env="QWEN_API_KEY",
        base_url=resolved_base_url,
        provider_name="qwen",
    )


def get_ollama_client(model: Optional[str] = None, base_url: Optional[str] = None) -> OpenAICompatibleClient:
    """Local Ollama OpenAI-compatible client (e.g. `llama3.1:8b` on `127.0.0.1:11434/v1`)."""
    resolved_url = (base_url or os.environ.get("OLLAMA_BASE_URL") or "http://127.0.0.1:11434/v1").rstrip("/")
    resolved_model = model or os.environ.get("OLLAMA_MODEL") or "llama3.1:8b"
    return OpenAICompatibleClient(
        model=resolved_model,
        api_key_env="OLLAMA_API_KEY",
        base_url=resolved_url,
        default_api_key="ollama",
        provider_name="ollama",
    )


def get_llm_metadata(client: Optional[BaseLLMClient] = None) -> dict[str, Any]:
    """Return provider, model, mock flag, and token usage metadata for an LLM client."""
    resolved = client or get_llm_client()
    return resolved.get_metadata()


def get_llm_client(provider: Optional[str] = None) -> BaseLLMClient:
    """
    Resolve an LLM client via explicit provider or environment credentials.

    Priority when `provider` is None (and `LLM_PROVIDER` env is unset):
    1. `ANTHROPIC_API_KEY` -> `AnthropicLLMClient`
    2. `OPENAI_API_KEY` -> `OpenAICompatibleClient` (gpt-4.1)
    3. `QWEN_API_KEY` + `QWEN_BASE_URL` -> `OpenAICompatibleClient` (Qwen3-32B-Instruct)
    4. `LLM_PROVIDER=ollama` (or `OLLAMA_MODEL` set explicitly) -> `get_ollama_client`
    5. Fallback -> `MockLLMClient`
    """
    selected = (provider or os.environ.get("LLM_PROVIDER") or "").strip().lower()
    if selected == "mock":
        return MockLLMClient()
    if selected == "ollama" or (not selected and os.environ.get("OLLAMA_MODEL")):
        try:
            return get_ollama_client()
        except Exception as exc:
            warnings.warn(f"OllamaClient init failed ({exc}); falling back to MockLLMClient.", RuntimeWarning)
            return MockLLMClient()
    if selected == "anthropic" or (not selected and os.environ.get("ANTHROPIC_API_KEY")):
        try:
            return AnthropicLLMClient()
        except Exception as exc:
            warnings.warn(f"AnthropicLLMClient init failed ({exc}); falling back to MockLLMClient.", RuntimeWarning)
            return MockLLMClient()
    if selected == "openai" or (not selected and os.environ.get("OPENAI_API_KEY")):
        try:
            return get_openai_client()
        except Exception as exc:
            warnings.warn(f"OpenAIClient init failed ({exc}); falling back to MockLLMClient.", RuntimeWarning)
            return MockLLMClient()
    if selected == "qwen" or (not selected and os.environ.get("QWEN_API_KEY") and os.environ.get("QWEN_BASE_URL")):
        try:
            return get_qwen_client()
        except Exception as exc:
            warnings.warn(f"QwenClient init failed ({exc}); falling back to MockLLMClient.", RuntimeWarning)
            return MockLLMClient()
    return MockLLMClient()
