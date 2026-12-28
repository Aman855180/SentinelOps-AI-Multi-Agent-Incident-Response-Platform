import React from "react";
import type { IncidentDetail, IncidentHistory, IncidentReport } from "../types";

interface Props {
  incident: IncidentDetail;
  history: IncidentHistory | null;
  report: IncidentReport | null;
}

export const ReportView: React.FC<Props> = ({ incident, history, report }) => {
  if (!report) {
    return (
      <div className="panel">
        <h3>Post-Incident Report</h3>
        <p className="muted">
          Report will be synthesized once the workflow reaches a terminal outcome (current status:{" "}
          <code>{incident.status}</code>).
        </p>
      </div>
    );
  }

  const llmInfo = (report.report_data?.llm as Record<string, unknown> | undefined) || undefined;
  const llmUsage = (report.report_data?.llm_usage as Record<string, unknown> | undefined) || undefined;

  return (
    <div className="timeline-stack">
      <div className="panel">
        <div className="panel-header">
          <h3>Post-Incident Summary — {report.alert_id}</h3>
          <span className={`badge status-${report.final_status}`}>{report.final_status}</span>
        </div>
        <div className="kpi-row compact-kpis">
          <div className="kpi-card">
            <span className="kpi-label">Service</span>
            <strong>{report.service}</strong>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Recovery Duration</span>
            <strong>
              {report.recovery_duration_ms != null ? `${report.recovery_duration_ms.toFixed(1)} ms` : "—"}
            </strong>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Tool Calls</span>
            <strong>{history?.tool_executions.length ?? 0}</strong>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Approvals</span>
            <strong>{history?.approvals.length ?? 0}</strong>
          </div>
          {llmInfo && (
            <div className="kpi-card">
              <span className="kpi-label">LLM Provider / Tokens</span>
              <strong style={{ fontSize: 13 }}>
                {String(llmInfo.provider || "unknown")} ({String(llmInfo.model || "")})
                {llmUsage?.total_tokens != null ? ` • ${String(llmUsage.total_tokens)} tok` : ""}
              </strong>
            </div>
          )}
        </div>

        <div className="two-col" style={{ marginTop: 14 }}>
          <div>
            <div className="field-label">Root Cause</div>
            <p>{incident.diagnosis?.hypothesis || incident.escalation_reason || "Not determined"}</p>

            <div className="field-label" style={{ marginTop: 12 }}>Verification Result</div>
            <pre className="code-block compact">
              {incident.verification_result
                ? JSON.stringify(incident.verification_result, null, 2)
                : "Not verified (escalated prior to automated mutation)"}
            </pre>
          </div>
          <div>
            <div className="field-label">Lessons Learned & Preventive Measures</div>
            {report.lessons_learned.length === 0 ? (
              <p className="muted">No extra preventive actions flagged.</p>
            ) : (
              <ul className="clean-list">
                {report.lessons_learned.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Generated Markdown Postmortem</h3>
        </div>
        <pre className="code-block">{report.summary_markdown}</pre>
      </div>
    </div>
  );
};
