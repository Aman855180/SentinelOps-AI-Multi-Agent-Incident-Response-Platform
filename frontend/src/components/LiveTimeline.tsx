import React from "react";
import type { IncidentDetail, IncidentHistory, LiveSSEEvent } from "../types";

interface Props {
  incident: IncidentDetail;
  history: IncidentHistory | null;
  liveEvents: LiveSSEEvent[];
  streaming: boolean;
}

export const LiveTimeline: React.FC<Props> = ({ incident, history, liveEvents, streaming }) => {
  const decisions = history?.decisions || [];
  const toolExecs = history?.tool_executions || [];
  const approvals = history?.approvals || [];

  return (
    <div className="timeline-stack">
      <div className="panel">
        <div className="panel-header">
          <h3>Workflow Progress & Verification</h3>
          <span className={`badge ${streaming ? "status-investigating" : `status-${incident.status}`}`}>
            {streaming ? "LIVE SSE STREAMING" : `STATUS: ${incident.status.toUpperCase()}`}
          </span>
        </div>
        <div className="stage-pills">
          {[
            "ingestion",
            "monitor",
            "investigators",
            "diagnosis",
            "decision",
            "reflection",
            "policy",
            "execution",
            "verification",
          ].map((stage) => {
            const matched =
              stage === "investigators"
                ? decisions.some((d) => d.agent.endsWith("_investigator"))
                : decisions.some((d) => d.agent === stage);
            return (
              <span key={stage} className={`stage-pill ${matched ? "stage-done" : "stage-pending"}`}>
                {stage}
              </span>
            );
          })}
        </div>
      </div>

      {liveEvents.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <h3>Live Stream Events ({liveEvents.length})</h3>
          </div>
          <div className="timeline-list">
            {liveEvents.map((ev, idx) => (
              <div key={idx} className="timeline-item">
                <div className="timeline-meta">
                  <span className="badge badge-neutral">{ev.event}</span>
                  <span className="muted mono">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                </div>
                <pre className="code-block compact">{JSON.stringify(ev.data, null, 2)}</pre>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h3>Agent Decisions ({decisions.length})</h3>
          </div>
          {decisions.length === 0 ? (
            <p className="muted">No decisions logged yet.</p>
          ) : (
            <div className="timeline-list">
              {decisions.map((d, idx) => (
                <div key={idx} className="timeline-item">
                  <div className="timeline-meta">
                    <strong>{d.agent}</strong>
                    {d.confidence != null && (
                      <span className="badge badge-neutral">conf {(d.confidence * 100).toFixed(0)}%</span>
                    )}
                    {d.validation_failed && <span className="badge sev-high">schema fallback</span>}
                  </div>
                  <div className="decision-text">{d.decision}</div>
                  <div className="muted">{d.reasoning}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3>Tool Executions ({toolExecs.length})</h3>
          </div>
          {toolExecs.length === 0 ? (
            <p className="muted">No tool invocations yet.</p>
          ) : (
            <div className="timeline-list">
              {toolExecs.map((tc, idx) => (
                <div key={idx} className="timeline-item">
                  <div className="timeline-meta">
                    <span className={`badge ${tc.success ? "status-resolved" : "sev-critical"}`}>
                      {tc.success ? "OK" : "FAIL"}
                    </span>
                    <code className="mono">{tc.tool_name}</code>
                    <span className="badge badge-neutral">
                      {tc.adapter} ({tc.mode})
                    </span>
                    <span className="muted">{tc.latency_ms.toFixed(0)}ms</span>
                  </div>
                  <pre className="code-block compact">{JSON.stringify(tc.arguments)}</pre>
                  {tc.error && <div className="error-text">{tc.error}</div>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {approvals.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <h3>Approval Audit Trail</h3>
          </div>
          <div className="timeline-list">
            {approvals.map((a) => (
              <div key={a.approval_id} className="timeline-item">
                <div className="timeline-meta">
                  <span className={`badge ${a.approved ? "status-resolved" : "sev-critical"}`}>
                    {a.approved ? "APPROVED" : "REJECTED"}
                  </span>
                  <strong>{a.approver}</strong>
                  <code className="mono">{a.action}</code>
                </div>
                <div className="muted">{a.reason}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
