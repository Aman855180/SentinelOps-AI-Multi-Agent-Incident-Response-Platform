import React, { useState } from "react";
import type {
  DemoEnvironmentStatus,
  DemoLogsResponse,
  DemoMonitoringStatus,
  IncidentSummary,
} from "../types";

interface Props {
  demoStatus: DemoEnvironmentStatus | null;
  monitoring: DemoMonitoringStatus | null;
  demoLogs: DemoLogsResponse | null;
  selectedLogService: string;
  autoRefresh: boolean;
  incidents: IncidentSummary[];
  busy: boolean;
  onRefresh: () => void;
  onToggleAutoRefresh: (enabled: boolean) => void;
  onSelectLogService: (service: string) => void;
  onEnableFault: (service: string, faultType: string, delayMs?: number) => Promise<void>;
  onDisableFault: (service: string, faultType?: string | null) => Promise<void>;
  onTrafficBurst: (requests: number, writeRatio: number) => Promise<void>;
  onSelectIncident: (id: string) => void;
}

const FAULT_SCENARIOS = [
  { label: "Payment High Latency (1200ms)", service: "payment-service", fault: "high_latency", delay: 1200 },
  { label: "Payment HTTP 500 Errors", service: "payment-service", fault: "error_500", delay: 0 },
  { label: "Order Service Unavailable (503)", service: "order-service", fault: "unavailable", delay: 0 },
  { label: "Inventory DB Degradation", service: "inventory-service", fault: "db_degradation", delay: 650 },
  { label: "Inventory Slow Response (900ms)", service: "inventory-service", fault: "slow_response", delay: 900 },
  { label: "Payment Load Spike", service: "payment-service", fault: "load_spike", delay: 0 },
];

export const DemoEnvironmentView: React.FC<Props> = ({
  demoStatus,
  monitoring,
  demoLogs,
  selectedLogService,
  autoRefresh,
  incidents,
  busy,
  onRefresh,
  onToggleAutoRefresh,
  onSelectLogService,
  onEnableFault,
  onDisableFault,
  onTrafficBurst,
  onSelectIncident,
}) => {
  const [selectedFaultIdx, setSelectedFaultIdx] = useState<number>(0);

  const probeEntries = monitoring
    ? [
        { name: "Prometheus", data: monitoring.prometheus },
        { name: "Loki", data: monitoring.loki },
        { name: "Alertmanager", data: monitoring.alertmanager },
        { name: "Grafana", data: monitoring.grafana },
      ]
    : [];

  const serviceEntries = Object.entries(demoStatus?.services || {});
  const liveDemoAlerts = incidents.filter((inc) =>
    ["api-gateway", "order-service", "payment-service", "inventory-service"].includes(inc.service) ||
    inc.alert_id.startsWith("AM-")
  );

  return (
    <div className="timeline-stack">
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3>Demo Environment & Monitoring Telemetry</h3>
            <span className="muted">
              Real-time HTTP connectivity and fault-control plane for demo-ecommerce microservices.
            </span>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <label style={{ display: "flex", alignItems: "center", gap: 4, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => onToggleAutoRefresh(e.target.checked)}
              />
              Auto-refresh (4s)
            </label>
            <span className={`badge ${monitoring?.adapter_mode === "integration" ? "status-resolved" : "status-awaiting_approval"}`}>
              {monitoring?.adapter_mode === "integration" ? "DATA SOURCE: LIVE INTEGRATION" : "DATA SOURCE: SIMULATION MODE"}
            </span>
            <button className="btn btn-secondary" onClick={onRefresh} disabled={busy}>
              Probe Services
            </button>
          </div>
        </div>

        <div className="two-col" style={{ marginTop: 12 }}>
          <div className="panel" style={{ margin: 0 }}>
            <h4>Monitoring Stack Connectivity</h4>
            {probeEntries.length === 0 ? (
              <p className="muted">Monitoring probe status not loaded.</p>
            ) : (
              <div className="timeline-list">
                {probeEntries.map((item) => (
                  <div key={item.name} className="timeline-item">
                    <div className="timeline-meta">
                      <strong>{item.name}</strong>
                      <span
                        className={`badge ${
                          item.data.status === "connected"
                            ? "status-resolved"
                            : item.data.status === "unreachable"
                            ? "sev-critical"
                            : "badge-neutral"
                        }`}
                      >
                        {item.data.status.toUpperCase()}
                      </span>
                      <span className="mono muted">{item.data.url || "not configured"}</span>
                    </div>
                    {item.data.error && <div className="error-text">{item.data.error}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="panel" style={{ margin: 0 }}>
            <h4>Controlled Fault Injection & Traffic Controls</h4>
            <p className="muted">
              Applies reversible faults strictly to configured demo-ecommerce services and logs audit events.
            </p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              <select
                value={selectedFaultIdx}
                onChange={(e) => setSelectedFaultIdx(Number(e.target.value))}
                disabled={busy}
                style={{ flex: 1, minWidth: 220 }}
              >
                {FAULT_SCENARIOS.map((item, idx) => (
                  <option key={`${item.service}-${item.fault}`} value={idx}>
                    {item.service}: {item.label}
                  </option>
                ))}
              </select>
              <button
                className="btn btn-primary"
                disabled={busy || !demoStatus?.configured}
                onClick={() => {
                  const chosen = FAULT_SCENARIOS[selectedFaultIdx];
                  void onEnableFault(chosen.service, chosen.fault, chosen.delay);
                }}
              >
                Inject Fault
              </button>
              <button
                className="btn btn-secondary"
                disabled={busy || !demoStatus?.configured}
                onClick={() => {
                  const chosen = FAULT_SCENARIOS[selectedFaultIdx];
                  void onDisableFault(chosen.service, null);
                }}
              >
                Clear Service Faults
              </button>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                className="btn btn-secondary"
                disabled={busy || !demoStatus?.configured}
                onClick={() => void onTrafficBurst(12, 0.6)}
              >
                Send 12 Real HTTP Orders/Requests
              </button>
            </div>
            {!demoStatus?.configured && (
              <div className="callout callout-warn" style={{ marginTop: 10 }}>
                Demo service URLs (`API_GATEWAY_URL`, `ORDER_SERVICE_URL`, `PAYMENT_SERVICE_URL`,
                `INVENTORY_SERVICE_URL`) are not configured on this backend process.
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Demo Application Services ({serviceEntries.length})</h3>
          <span className="badge badge-neutral">LIVE HTTP PROBE</span>
        </div>
        {serviceEntries.length === 0 ? (
          <p className="muted">No demo services configured.</p>
        ) : (
          <div className="two-col">
            {serviceEntries.map(([name, svc]) => (
              <div key={name} className="hyp-card">
                <div className="hyp-top">
                  <strong>{name}</strong>
                  <span
                    className={`badge ${
                      svc.status === "ok"
                        ? "status-resolved"
                        : svc.status === "degraded"
                        ? "status-awaiting_approval"
                        : "sev-critical"
                    }`}
                  >
                    {svc.status.toUpperCase()}
                  </span>
                </div>
                <div className="mono muted" style={{ marginBottom: 6 }}>
                  {svc.url}
                </div>
                {svc.telemetry ? (
                  <div className="kv-grid">
                    <div>
                      <span className="field-label">Requests (window)</span>
                      <div>{svc.telemetry.window_requests}</div>
                    </div>
                    <div>
                      <span className="field-label">Error Rate</span>
                      <div>{svc.telemetry.error_rate_pct}%</div>
                    </div>
                    <div>
                      <span className="field-label">P99 Latency</span>
                      <div>{svc.telemetry.p99_latency_ms} ms</div>
                    </div>
                    <div>
                      <span className="field-label">Active Faults</span>
                      <div>{(svc.active_faults || []).join(", ") || "none"}</div>
                    </div>
                  </div>
                ) : (
                  <div className="error-text">{svc.error || "Service unreachable"}</div>
                )}
                {(svc.active_faults || []).length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <button
                      className="btn btn-secondary"
                      disabled={busy}
                      onClick={() => void onDisableFault(name, null)}
                    >
                      Disable All Faults on {name}
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <div>
            <h3>Live Service Logs (Loki)</h3>
            <span className="muted mono">{demoLogs?.query || `{service="${selectedLogService}"}`}</span>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <select
              value={selectedLogService}
              onChange={(e) => onSelectLogService(e.target.value)}
            >
              <option value="payment-service">payment-service</option>
              <option value="order-service">order-service</option>
              <option value="inventory-service">inventory-service</option>
              <option value="api-gateway">api-gateway</option>
            </select>
            <span className="badge badge-neutral">
              {demoLogs?.status ? `LOKI: ${demoLogs.status.toUpperCase()}` : "LOKI: UNKNOWN"}
            </span>
          </div>
        </div>
        {!demoLogs || !demoLogs.configured ? (
          <p className="muted">Loki URL not configured.</p>
        ) : demoLogs.error ? (
          <div className="error-text">{demoLogs.error}</div>
        ) : demoLogs.lines.length === 0 ? (
          <p className="muted">No log entries matched yet for {selectedLogService}.</p>
        ) : (
          <pre className="code-block compact" style={{ maxHeight: 220, overflowY: "auto" }}>
            {demoLogs.lines.join("\n")}
          </pre>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h3>Recent Live Demo Alerts &amp; Remediations ({liveDemoAlerts.length})</h3>
          <span className="badge badge-neutral">DB RECORDS ONLY</span>
        </div>
        {liveDemoAlerts.length === 0 ? (
          <p className="muted">No live demo-service alerts ingested yet.</p>
        ) : (
          <div className="timeline-list">
            {liveDemoAlerts.slice(0, 10).map((inc) => (
              <div
                key={inc.id}
                className="timeline-item"
                style={{ cursor: "pointer" }}
                onClick={() => onSelectIncident(inc.id)}
              >
                <div className="timeline-meta">
                  <span className="mono"><strong>{inc.alert_id}</strong></span>
                  <span>{inc.service}</span>
                  <span className="mono">
                    {inc.metric}={inc.value} (SLO &le; {inc.threshold})
                  </span>
                  <span className={`badge status-${inc.status}`}>{inc.status}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
