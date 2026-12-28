import React from "react";
import type { IncidentDetail, IncidentHistory } from "../types";

interface Props {
  incident: IncidentDetail;
  history: IncidentHistory | null;
  busy?: boolean;
  onVerify?: (id: string) => Promise<void>;
}

export const IncidentInvestigationView: React.FC<Props> = ({ incident, history, busy, onVerify }) => {
  const ver = incident.verification_result;
  const evidenceRefs = history?.evidence_references || [];

  return (
    <div className="timeline-stack">
      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h3>Service Health &amp; Verification</h3>
            <div style={{ display: "flex", gap: 6 }}>
              {ver && (
                <span className="badge badge-neutral">
                  {ver.mode === "integration" ? "LIVE TELEMETRY" : "SIMULATION"}
                </span>
              )}
              {ver && (
                <span className={`badge ${ver.within_slo ? "status-resolved" : "sev-critical"}`}>
                  {ver.within_slo ? "WITHIN SLO" : "SLO BREACH"}
                </span>
              )}
            </div>
          </div>
          <div className="kv-grid">
            <div>
              <span className="field-label">Service</span>
              <div>{incident.service}</div>
            </div>
            <div>
              <span className="field-label">Trigger Metric</span>
              <div className="mono">
                {incident.metric} = {incident.value} (SLO &le; {incident.threshold})
              </div>
            </div>
            <div>
              <span className="field-label">Post-Remediation Check</span>
              <div className="mono">
                {ver ? `${ver.value} (${ver.source || ver.mode || "sim"})` : "Not executed"}
              </div>
            </div>
            <div>
              <span className="field-label">Retries / Loops</span>
              <div>
                {incident.retry_count} tool retries / {incident.remediation_loops} loop(s)
              </div>
            </div>
          </div>
          {incident.parent_incident_id && (
            <div className="callout" style={{ marginTop: 12 }}>
              <strong>Cascading Correlation:</strong> Linked to root incident{" "}
              <code className="mono">{incident.parent_incident_id}</code>
              {incident.correlation_reason ? ` — ${incident.correlation_reason}` : ""}
              {incident.status === "correlated" && onVerify && (
                <div style={{ marginTop: 8 }}>
                  <button
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void onVerify(incident.id)}
                  >
                    Verify Secondary Recovery (Prometheus / SLO Check)
                  </button>
                </div>
              )}
            </div>
          )}
          {incident.escalation_reason && (
            <div className="callout callout-warn" style={{ marginTop: 12 }}>
              <strong>Escalation:</strong> {incident.escalation_reason}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3>Remediation Plan & Reflection</h3>
            {incident.policy_decision && (
              <span
                className={`badge ${
                  incident.policy_decision.allowed ? "status-resolved" : "status-awaiting_approval"
                }`}
              >
                Policy: {incident.policy_decision.verdict}
              </span>
            )}
          </div>
          {incident.remediation_plan ? (
            <>
              <div>
                <strong>{incident.remediation_plan.action}</strong>{" "}
                <span className="muted">({incident.remediation_plan.blast_radius})</span>
              </div>
              <p className="muted" style={{ marginTop: 6 }}>
                {incident.remediation_plan.expected_outcome}
              </p>
              <pre className="code-block compact">
                {JSON.stringify(incident.remediation_plan.arguments, null, 2)}
              </pre>
              {incident.reflection && (
                <div className="callout" style={{ marginTop: 10 }}>
                  <strong>Reflection Critic:</strong> {incident.reflection.critique}
                </div>
              )}
            </>
          ) : (
            <p className="muted">No remediation plan generated yet.</p>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Root-Cause Hypotheses</h3>
          <div style={{ display: "flex", gap: 6 }}>
            <span className="badge badge-neutral">AGENT ANALYSIS</span>
            {incident.diagnosis && (
              <span className="badge badge-neutral">
                Primary confidence: {(incident.diagnosis.confidence * 100).toFixed(0)}%
              </span>
            )}
          </div>
        </div>
        {incident.diagnosis && (
          <p style={{ marginBottom: 12 }}>
            <strong>Primary:</strong> {incident.diagnosis.hypothesis}
            <br />
            <span className="muted">{incident.diagnosis.reasoning}</span>
          </p>
        )}
        {incident.hypotheses.length > 0 && (
          <div className="hypotheses-list">
            {incident.hypotheses.map((h, i) => (
              <div key={i} className="hyp-card">
                <div className="hyp-top">
                  <strong>{h.hypothesis}</strong>
                  <span className="badge badge-neutral">
                    {h.category} • {(h.confidence * 100).toFixed(0)}%
                  </span>
                </div>
                {h.supporting_evidence.length > 0 && (
                  <div className="muted">Supporting: {h.supporting_evidence.join(", ")}</div>
                )}
                {h.contradictory_evidence.length > 0 && (
                  <div className="error-text">Contradictory: {h.contradictory_evidence.join(", ")}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Evidence References & Observations ({evidenceRefs.length})</h3>
        </div>
        {evidenceRefs.length === 0 ? (
          <p className="muted">No evidence references recorded yet.</p>
        ) : (
          <div className="timeline-list">
            {evidenceRefs.map((ev, i) => (
              <div key={i} className="timeline-item">
                <div className="timeline-meta">
                  <span className="badge badge-neutral">{ev.source_agent}</span>
                  <span className="mono">{ev.evidence_type}</span>
                  <span>{ev.reference}</span>
                </div>
                {ev.payload && (
                  <pre className="code-block compact">{JSON.stringify(ev.payload, null, 2)}</pre>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
