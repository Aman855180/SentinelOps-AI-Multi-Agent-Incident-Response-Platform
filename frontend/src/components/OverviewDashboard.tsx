import React from "react";
import type { AnalyticsData, IncidentSummary } from "../types";

interface Props {
  analytics: AnalyticsData | null;
  incidents: IncidentSummary[];
  selectedId: string | null;
  statusFilter: string;
  severityFilter: string;
  onStatusFilterChange: (v: string) => void;
  onSeverityFilterChange: (v: string) => void;
  onSelectIncident: (id: string) => void;
}

export const OverviewDashboard: React.FC<Props> = ({
  analytics,
  incidents,
  selectedId,
  statusFilter,
  severityFilter,
  onStatusFilterChange,
  onSeverityFilterChange,
  onSelectIncident,
}) => {
  const dist = analytics?.severity_distribution || {};
  const maxSev = Math.max(1, ...Object.values(dist));
  const mttr =
    analytics?.mean_time_to_resolution_ms != null
      ? `${analytics.mean_time_to_resolution_ms.toFixed(0)} ms`
      : "—";

  return (
    <div className="overview-grid">
      <div className="kpi-row">
        <div className="kpi-card">
          <span className="kpi-label">Total Incidents</span>
          <strong className="kpi-value">{analytics?.total_incidents ?? 0}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Active</span>
          <strong className="kpi-value kpi-info">{analytics?.active_incidents ?? 0}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Awaiting Approval</span>
          <strong className="kpi-value kpi-warn">{analytics?.awaiting_approval ?? 0}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Critical</span>
          <strong className="kpi-value kpi-crit">{analytics?.critical_incidents ?? 0}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Resolved</span>
          <strong className="kpi-value kpi-ok">{analytics?.resolved_incidents ?? 0}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Mean Time To Resolution</span>
          <strong className="kpi-value">{mttr}</strong>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Severity Distribution</h3>
        </div>
        <div className="sev-bars">
          {(["critical", "high", "medium", "low"] as const).map((sev) => {
            const count = dist[sev] || 0;
            const pct = Math.round((count / maxSev) * 100);
            return (
              <div key={sev} className="sev-bar-row">
                <span className={`badge sev-${sev}`}>{sev}</span>
                <div className="bar-track">
                  <div className={`bar-fill sev-${sev}`} style={{ width: `${pct}%` }} />
                </div>
                <span className="sev-count">{count}</span>
              </div>
            );
          })}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Incidents & Recent Activity</h3>
          <div className="filters">
            <select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => onStatusFilterChange(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="awaiting_approval">awaiting_approval</option>
              <option value="correlated">correlated</option>
              <option value="resolved">resolved</option>
              <option value="escalated">escalated</option>
              <option value="duplicate">duplicate</option>
              <option value="received">received</option>
            </select>
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => onSeverityFilterChange(e.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
            </select>
          </div>
        </div>

        {incidents.length === 0 ? (
          <p className="muted">No incidents recorded yet. Trigger a scenario above to start.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alert ID</th>
                  <th>Service</th>
                  <th>Metric</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Loops</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    className={inc.id === selectedId ? "row-selected" : ""}
                    onClick={() => onSelectIncident(inc.id)}
                  >
                    <td className="mono">{inc.alert_id}</td>
                    <td>{inc.service}</td>
                    <td className="mono">
                      {inc.metric}: {inc.value} / {inc.threshold}
                    </td>
                    <td>
                      <span className={`badge sev-${inc.severity}`}>{inc.severity}</span>
                    </td>
                    <td>
                      <span className={`badge status-${inc.status}`}>{inc.status}</span>
                      {inc.parent_incident_id && (
                        <div className="muted" style={{ fontSize: 11 }}>
                          cascaded
                        </div>
                      )}
                    </td>
                    <td>{inc.remediation_loops}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
