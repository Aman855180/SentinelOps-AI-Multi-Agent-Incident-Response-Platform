import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  approveIncident,
  createIncident,
  disableDemoFault,
  enableDemoFault,
  fetchAnalytics,
  fetchDemoLogs,
  fetchDemoMonitoringStatus,
  fetchDemoStatus,
  fetchHealth,
  fetchIncidentDetail,
  fetchIncidentHistory,
  fetchIncidentReport,
  fetchIncidents,
  rejectIncident,
  runIncident,
  subscribeIncidentEvents,
  triggerDemoTrafficBurst,
  verifyIncident,
} from "./api";
import { ApprovalPanel } from "./components/ApprovalPanel";
import { DemoEnvironmentView } from "./components/DemoEnvironmentView";
import { IncidentInvestigationView } from "./components/IncidentInvestigationView";
import { LiveTimeline } from "./components/LiveTimeline";
import { OverviewDashboard } from "./components/OverviewDashboard";
import { ReportView } from "./components/ReportView";
import { SCENARIO_PRESETS } from "./presets";
import type {
  AnalyticsData,
  DemoEnvironmentStatus,
  DemoLogsResponse,
  DemoMonitoringStatus,
  IncidentDetail,
  IncidentHistory,
  IncidentReport,
  IncidentSummary,
  LiveSSEEvent,
  LlmInfo,
} from "./types";

type TabKey = "overview" | "demo" | "investigation" | "timeline" | "report";

const DEV_TOKENS = [
  { label: "Operator (dev-operator-key)", token: "dev-operator-key" },
  { label: "Viewer (dev-viewer-key)", token: "dev-viewer-key" },
  { label: "Admin (dev-admin-key)", token: "dev-admin-key" },
];

export const App: React.FC = () => {
  const [token, setToken] = useState<string>("dev-operator-key");
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [selectedPreset, setSelectedPreset] = useState<string>(SCENARIO_PRESETS[0].key);
  const [healthText, setHealthText] = useState<string>("Connecting...");
  const [llmInfo, setLlmInfo] = useState<LlmInfo | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsData | null>(null);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("");

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [history, setHistory] = useState<IncidentHistory | null>(null);
  const [report, setReport] = useState<IncidentReport | null>(null);
  const [liveEvents, setLiveEvents] = useState<LiveSSEEvent[]>([]);
  const [streaming, setStreaming] = useState<boolean>(false);

  const [busy, setBusy] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [demoStatus, setDemoStatus] = useState<DemoEnvironmentStatus | null>(null);
  const [demoMonitoring, setDemoMonitoring] = useState<DemoMonitoringStatus | null>(null);
  const [demoLogs, setDemoLogs] = useState<DemoLogsResponse | null>(null);
  const [selectedLogService, setSelectedLogService] = useState<string>("payment-service");
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const sseCancelRef = useRef<(() => void) | null>(null);

  const refreshDemoEnvironment = useCallback(async () => {
    try {
      const [dStatus, dMon, dLogs] = await Promise.all([
        fetchDemoStatus(token),
        fetchDemoMonitoringStatus(token),
        fetchDemoLogs(token, selectedLogService, 30),
      ]);
      setDemoStatus(dStatus);
      setDemoMonitoring(dMon);
      setDemoLogs(dLogs);
    } catch {
      // Ignore probe failure when backend offline; refreshOverview displays main error.
    }
  }, [token, selectedLogService]);

  const refreshOverview = useCallback(async () => {
    try {
      const [h, a, list] = await Promise.all([
        fetchHealth(token),
        fetchAnalytics(token),
        fetchIncidents(token, {
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
        }),
      ]);
      setHealthText(`${h.status.toUpperCase()} • ${h.database.dialect} • ${h.checkpointer_type} (${h.adapter_mode})`);
      setLlmInfo(h.llm ?? null);
      setAnalytics(a);
      setIncidents(list);
      setErrorMsg(null);
      void refreshDemoEnvironment();
    } catch (err) {
      setErrorMsg((err as Error).message);
      setHealthText("Backend unavailable");
    }
  }, [token, statusFilter, severityFilter, refreshDemoEnvironment]);

  const loadIncidentBundle = useCallback(
    async (id: string) => {
      try {
        const [d, h] = await Promise.all([
          fetchIncidentDetail(token, id),
          fetchIncidentHistory(token, id),
        ]);
        setDetail(d);
        setHistory(h);
        try {
          const r = await fetchIncidentReport(token, id);
          setReport(r);
        } catch {
          setReport(null);
        }
      } catch (err) {
        setErrorMsg((err as Error).message);
      }
    },
    [token]
  );

  useEffect(() => {
    refreshOverview();
  }, [refreshOverview]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void refreshOverview();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, refreshOverview]);

  useEffect(() => {
    if (!selectedId) return;
    loadIncidentBundle(selectedId);

    if (sseCancelRef.current) {
      sseCancelRef.current();
    }
    setLiveEvents([]);
    setStreaming(false);
    const unsub = subscribeIncidentEvents(
      token,
      selectedId,
      false,
      (ev) => setLiveEvents((prev) => [...prev, ev]),
      () => {}
    );
    sseCancelRef.current = unsub;
    return () => unsub();
  }, [selectedId, token, loadIncidentBundle]);

  const handleTriggerScenario = async () => {
    const preset = SCENARIO_PRESETS.find((p) => p.key === selectedPreset) || SCENARIO_PRESETS[0];
    setBusy(true);
    setErrorMsg(null);
    try {
      // Create first without auto_run so SSE live stream captures every node step.
      const created = await createIncident(token, preset.makeAlert(), false);
      setSelectedId(created.id);
      setDetail(created);
      setLiveEvents([]);
      setActiveTab("timeline");

      if (sseCancelRef.current) {
        sseCancelRef.current();
      }
      setStreaming(true);
      const unsub = subscribeIncidentEvents(
        token,
        created.id,
        true,
        (ev) => {
          setLiveEvents((prev) => [...prev, ev]);
          if (ev.event === "workflow_completed" || ev.event === "approval_required") {
            setStreaming(false);
          }
        },
        () => setStreaming(false)
      );
      sseCancelRef.current = unsub;

      await runIncident(token, created.id);
      setStreaming(false);
      await Promise.all([refreshOverview(), loadIncidentBundle(created.id)]);
    } catch (err) {
      setStreaming(false);
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async (reason: string) => {
    if (!selectedId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await approveIncident(token, selectedId, reason);
      await Promise.all([refreshOverview(), loadIncidentBundle(selectedId)]);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleReject = async (reason: string) => {
    if (!selectedId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await rejectIncident(token, selectedId, reason);
      await Promise.all([refreshOverview(), loadIncidentBundle(selectedId)]);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifySecondary = async (incidentId: string) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await verifyIncident(token, incidentId);
      await Promise.all([refreshOverview(), loadIncidentBundle(incidentId)]);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleEnableDemoFault = async (service: string, faultType: string, delayMs?: number) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await enableDemoFault(token, { service, fault_type: faultType, delay_ms: delayMs });
      await refreshDemoEnvironment();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDisableDemoFault = async (service: string, faultType?: string | null) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await disableDemoFault(token, { service, fault_type: faultType });
      await refreshDemoEnvironment();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDemoTrafficBurst = async (requests: number, writeRatio: number) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await triggerDemoTrafficBurst(token, { requests, write_ratio: writeRatio });
      await refreshDemoEnvironment();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1>Autonomous SRE Incident Response</h1>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginTop: 4 }}>
            <span className="muted mono">{healthText}</span>
            {llmInfo && (
              <span
                className={`badge ${llmInfo.is_mock ? "status-awaiting_approval" : "status-resolved"}`}
                title={`Provider: ${llmInfo.provider} | Model: ${llmInfo.model}`}
              >
                {llmInfo.is_mock ? "LLM: MOCK" : "LLM: LIVE"} • {llmInfo.provider} ({llmInfo.model})
              </span>
            )}
          </div>
        </div>
        <div className="topbar-controls">
          <label className="token-select">
            <span className="muted">Role / Token:</span>
            <select value={token} onChange={(e) => setToken(e.target.value)}>
              {DEV_TOKENS.map((t) => (
                <option key={t.token} value={t.token}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
          <button className="btn btn-secondary" onClick={refreshOverview} disabled={busy}>
            Refresh
          </button>
        </div>
      </header>

      <section className="trigger-bar panel">
        <div className="trigger-info">
          <label className="field-label" htmlFor="preset-select">
            Run Scenario through 9-Agent Pipeline
          </label>
          <select
            id="preset-select"
            value={selectedPreset}
            onChange={(e) => setSelectedPreset(e.target.value)}
            disabled={busy}
          >
            {SCENARIO_PRESETS.map((p) => (
              <option key={p.key} value={p.key}>
                {p.label} — {p.description}
              </option>
            ))}
          </select>
        </div>
        <button className="btn btn-primary" onClick={handleTriggerScenario} disabled={busy}>
          {busy ? "Running Agents..." : "Trigger & Stream Incident"}
        </button>
      </section>

      {errorMsg && (
        <div className="callout callout-error">
          <strong>Error:</strong> {errorMsg}
        </div>
      )}

      {detail && (
        <ApprovalPanel
          incident={detail}
          busy={busy}
          onApprove={handleApprove}
          onReject={handleReject}
        />
      )}

      <nav className="tabs">
        <button
          className={`tab ${activeTab === "overview" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("overview")}
        >
          Overview Dashboard
        </button>
        <button
          className={`tab ${activeTab === "demo" ? "tab-active" : ""}`}
          onClick={() => {
            setActiveTab("demo");
            void refreshDemoEnvironment();
          }}
        >
          Demo Environment
        </button>
        <button
          className={`tab ${activeTab === "investigation" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("investigation")}
          disabled={!detail}
        >
          Investigation {detail ? `(${detail.alert_id})` : ""}
        </button>
        <button
          className={`tab ${activeTab === "timeline" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("timeline")}
          disabled={!detail}
        >
          Live Agent Timeline {streaming ? "• LIVE" : ""}
        </button>
        <button
          className={`tab ${activeTab === "report" ? "tab-active" : ""}`}
          onClick={() => setActiveTab("report")}
          disabled={!detail}
        >
          Incident Report
        </button>
      </nav>

      <main className="main-content">
        {activeTab === "overview" && (
          <OverviewDashboard
            analytics={analytics}
            incidents={incidents}
            selectedId={selectedId}
            statusFilter={statusFilter}
            severityFilter={severityFilter}
            onStatusFilterChange={setStatusFilter}
            onSeverityFilterChange={setSeverityFilter}
            onSelectIncident={(id) => {
              setSelectedId(id);
              setActiveTab("investigation");
            }}
          />
        )}
        {activeTab === "demo" && (
          <DemoEnvironmentView
            demoStatus={demoStatus}
            monitoring={demoMonitoring}
            demoLogs={demoLogs}
            selectedLogService={selectedLogService}
            autoRefresh={autoRefresh}
            incidents={incidents}
            busy={busy}
            onRefresh={() => void refreshDemoEnvironment()}
            onToggleAutoRefresh={setAutoRefresh}
            onSelectLogService={(svc) => {
              setSelectedLogService(svc);
            }}
            onEnableFault={handleEnableDemoFault}
            onDisableFault={handleDisableDemoFault}
            onTrafficBurst={handleDemoTrafficBurst}
            onSelectIncident={(id) => {
              setSelectedId(id);
              setActiveTab("investigation");
            }}
          />
        )}
        {activeTab === "investigation" && detail && (
          <IncidentInvestigationView
            incident={detail}
            history={history}
            busy={busy}
            onVerify={handleVerifySecondary}
          />
        )}
        {activeTab === "timeline" && detail && (
          <LiveTimeline
            incident={detail}
            history={history}
            liveEvents={liveEvents}
            streaming={streaming}
          />
        )}
        {activeTab === "report" && detail && (
          <ReportView incident={detail} history={history} report={report} />
        )}
      </main>
    </div>
  );
};
export default App;
