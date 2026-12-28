import type { TelemetryAlert } from "./types";

export interface ScenarioPreset {
  key: string;
  label: string;
  description: string;
  makeAlert: () => TelemetryAlert;
}

const uid = () => Math.random().toString(36).slice(2, 6).toUpperCase();

export const SCENARIO_PRESETS: ScenarioPreset[] = [
  {
    key: "payments",
    label: "OOM Spike (payments-worker)",
    description: "Memory 98.5% > 90% -> auto scale_service -> verify SLO -> resolved",
    makeAlert: () => ({
      alert_id: `ALT-OOM-${uid()}`,
      service: "payments-worker",
      metric: "memory_usage_pct",
      value: 98.5,
      threshold: 90.0,
      severity: "high",
      raw_payload: { source: "prometheus", rule: "payments-oom-risk" },
    }),
  },
  {
    key: "unknown",
    label: "App Crash + Retry (notification-service)",
    description: "Error rate 12% > 5% -> restart_service (1st fails, retry succeeds) -> verified",
    makeAlert: () => ({
      alert_id: `ALT-APP-${uid()}`,
      service: "notification-service",
      metric: "error_rate_pct",
      value: 12.0,
      threshold: 5.0,
      severity: "medium",
      raw_payload: { source: "prometheus", rule: "generic-error-rate" },
    }),
  },
  {
    key: "deploy_regression",
    label: "Deploy Regression — HITL Approval",
    description: "Triggers rollback_deployment -> pauses at AWAITING_APPROVAL for human operator",
    makeAlert: () => ({
      alert_id: `ALT-DEP-${uid()}`,
      service: "notification-service",
      metric: "error_rate_pct",
      value: 18.4,
      threshold: 5.0,
      severity: "high",
      raw_payload: {
        source: "prometheus",
        rule: "post-deploy-error-spike",
        simulate_deploy_regression: true,
        deploy_version: "v2.14.3",
      },
    }),
  },
  {
    key: "checkout",
    label: "DB Dependency Degradation (checkout-api)",
    description: "p99 latency 4200ms > 800ms -> upstream DB degraded -> escalated",
    makeAlert: () => ({
      alert_id: `ALT-DB-${uid()}`,
      service: "checkout-api",
      metric: "p99_latency_ms",
      value: 4200.0,
      threshold: 800.0,
      severity: "high",
      raw_payload: { source: "prometheus", rule: "checkout-latency-p99" },
    }),
  },
  {
    key: "transient",
    label: "Transient / Low-Confidence (reporting-service)",
    description: "Queue depth 150 > 100 with no error signatures -> low confidence -> escalated",
    makeAlert: () => ({
      alert_id: `ALT-TRN-${uid()}`,
      service: "reporting-service",
      metric: "queue_depth",
      value: 150.0,
      threshold: 100.0,
      severity: "low",
      raw_payload: { source: "prometheus", rule: "reporting-queue-depth" },
    }),
  },
];
