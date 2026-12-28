export type Severity = "low" | "medium" | "high" | "critical";

export interface TelemetryAlert {
  alert_id: string;
  service: string;
  metric: string;
  value: number;
  threshold: number;
  severity: Severity;
  raw_payload: Record<string, unknown>;
}

export interface IncidentSummary {
  id: string;
  alert_id: string;
  thread_id: string;
  tenant_id: string;
  service: string;
  metric: string;
  value: number;
  threshold: number;
  severity: Severity;
  status: string;
  is_duplicate: boolean;
  duplicate_of: string | null;
  parent_incident_id?: string | null;
  correlation_group_id?: string | null;
  correlation_reason?: string | null;
  retry_count: number;
  remediation_loops: number;
  recovery_duration_ms: number | null;
  created_at: string;
  updated_at: string;
}

export interface Hypothesis {
  hypothesis: string;
  category: string;
  confidence: number;
  supporting_evidence: string[];
  contradictory_evidence: string[];
}

export interface DiagnosisData {
  hypothesis: string;
  confidence: number;
  reasoning: string;
  evidence_refs?: string[];
  category?: string;
}

export interface RemediationPlan {
  action: string;
  arguments: Record<string, unknown>;
  reasoning: string;
  confidence: number;
  expected_outcome: string;
  risk_level: Severity;
  blast_radius: string;
  is_destructive: boolean;
  alternatives: string[];
  verification_criteria: Record<string, unknown>;
}

export interface PolicyDecision {
  verdict: "allow" | "require_approval" | "deny";
  allowed: boolean;
  requires_approval: boolean;
  risk_level: Severity;
  action: string;
  sanitized_arguments: Record<string, unknown>;
  approval_id?: string | null;
  approved_by?: string | null;
  reasons: string[];
  violated_rules: string[];
}

export interface PendingApproval {
  approval_id: string;
  incident_id: string;
  thread_id: string;
  service: string;
  action: string;
  arguments: Record<string, unknown>;
  risk_level: Severity;
  reasons: string[];
  diagnosis?: DiagnosisData | null;
  expires_at?: string;
}

export interface VerificationResult {
  service: string;
  metric: string;
  value: number;
  threshold: number;
  comparison: string;
  within_slo: boolean;
  mode?: string;
  source?: string;
}

export interface IncidentDetail extends IncidentSummary {
  triage?: Record<string, unknown> | null;
  diagnosis?: DiagnosisData | null;
  hypotheses: Hypothesis[];
  remediation_plan?: RemediationPlan | null;
  reflection?: {
    approved: boolean;
    critique: string;
    unsupported_assumptions: string[];
    should_escalate: boolean;
  } | null;
  chosen_action?: {
    action: string;
    arguments: Record<string, unknown>;
    reasoning: string;
    confidence: number;
  } | null;
  policy_decision?: PolicyDecision | null;
  pending_approval?: PendingApproval | null;
  execution_result?: Record<string, unknown> | null;
  verification_result?: VerificationResult | null;
  escalation_reason?: string | null;
}

export interface DecisionRecord {
  agent: string;
  reasoning: string;
  decision: string;
  confidence: number | null;
  validation_failed: boolean;
  created_at: string;
}

export interface ToolExecutionRecord {
  tool_name: string;
  adapter: string;
  mode: string;
  arguments: Record<string, unknown>;
  result: Record<string, unknown> | null;
  success: boolean;
  timed_out: boolean;
  uncertain_mutation: boolean;
  latency_ms: number;
  error: string | null;
  created_at: string;
}

export interface EvidenceRecord {
  source_agent: string;
  evidence_type: string;
  reference: string;
  payload: Record<string, unknown> | null;
}

export interface ApprovalHistoryRecord {
  approval_id: string;
  approved: boolean;
  approver: string;
  action: string;
  arguments: Record<string, unknown>;
  reason: string;
  created_at: string;
}

export interface IncidentHistory {
  incident_id: string;
  status: string;
  decisions: DecisionRecord[];
  tool_executions: ToolExecutionRecord[];
  evidence_references: EvidenceRecord[];
  approvals: ApprovalHistoryRecord[];
}

export interface IncidentReport {
  incident_id: string;
  alert_id: string;
  service: string;
  final_status: string;
  recovery_duration_ms: number | null;
  summary_markdown: string;
  report_data: Record<string, unknown>;
  lessons_learned: string[];
  created_at: string;
}

export interface AnalyticsData {
  total_incidents: number;
  active_incidents: number;
  critical_incidents: number;
  resolved_incidents: number;
  escalated_incidents: number;
  awaiting_approval: number;
  mean_time_to_resolution_ms: number | null;
  severity_distribution: Record<string, number>;
  recent_activity: Array<{
    id: string;
    alert_id: string;
    service: string;
    severity: Severity;
    status: string;
    created_at: string;
  }>;
}

export interface LiveSSEEvent {
  event: string;
  incident_id: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export interface MonitoringProbeStatus {
  configured: boolean;
  status: "connected" | "unreachable" | "not_configured" | string;
  url: string | null;
  error?: string;
}

export interface DemoMonitoringStatus {
  adapter_mode: string;
  prometheus: MonitoringProbeStatus;
  loki: MonitoringProbeStatus;
  alertmanager: MonitoringProbeStatus;
  grafana: MonitoringProbeStatus;
}

export interface DemoServiceTelemetry {
  service: string;
  service_up: number;
  window_requests: number;
  window_errors: number;
  error_rate_pct: number;
  p99_latency_ms: number;
  http_request_rate: number;
  payment_failure_rate_pct?: number;
  db_connection_errors?: number;
}

export interface DemoServiceState {
  configured: boolean;
  reachable: boolean;
  url: string;
  status: string;
  active_faults?: string[];
  telemetry?: DemoServiceTelemetry;
  error?: string;
}

export interface DemoEnvironmentStatus {
  configured: boolean;
  adapter_mode: string;
  services: Record<string, DemoServiceState>;
}

export interface DemoLogsResponse {
  configured: boolean;
  status: string;
  service: string;
  query?: string;
  lines: string[];
  error?: string;
  source: string;
}

export interface LlmInfo {
  provider: string;
  model: string;
  is_mock: boolean;
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
    calls?: number;
  };
}
