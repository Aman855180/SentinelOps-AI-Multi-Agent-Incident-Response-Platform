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
  TelemetryAlert,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api";

async function apiRequest<T>(
  path: string,
  token: string,
  options: RequestInit = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      // ignore non-json body
    }
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export function fetchHealth(token: string) {
  return apiRequest<{
    status: string;
    database: { status: string; dialect: string };
    adapter_mode: string;
    checkpointer_type: string;
    llm?: LlmInfo;
  }>("/health", token);
}

export function fetchAnalytics(token: string) {
  return apiRequest<AnalyticsData>("/analytics", token);
}

export function fetchIncidents(
  token: string,
  filters?: { status?: string; severity?: string; service?: string }
) {
  const params = new URLSearchParams();
  if (filters?.status) params.set("status", filters.status);
  if (filters?.severity) params.set("severity", filters.severity);
  if (filters?.service) params.set("service", filters.service);
  const qs = params.toString();
  return apiRequest<IncidentSummary[]>(`/incidents${qs ? `?${qs}` : ""}`, token);
}

export function createIncident(token: string, alert: TelemetryAlert, autoRun: boolean) {
  return apiRequest<IncidentDetail>("/incidents", token, {
    method: "POST",
    body: JSON.stringify({ alert, auto_run: autoRun }),
  });
}

export function runIncident(token: string, incidentId: string) {
  return apiRequest<IncidentDetail>(`/incidents/${incidentId}/run`, token, {
    method: "POST",
  });
}

export function fetchIncidentDetail(token: string, incidentId: string) {
  return apiRequest<IncidentDetail>(`/incidents/${incidentId}`, token);
}

export function fetchIncidentHistory(token: string, incidentId: string) {
  return apiRequest<IncidentHistory>(`/incidents/${incidentId}/history`, token);
}

export function fetchIncidentReport(token: string, incidentId: string) {
  return apiRequest<IncidentReport>(`/incidents/${incidentId}/report`, token);
}

export function approveIncident(token: string, incidentId: string, reason: string) {
  return apiRequest<IncidentDetail>(`/incidents/${incidentId}/approve`, token, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });
}

export function rejectIncident(token: string, incidentId: string, reason: string) {
  return apiRequest<IncidentDetail>(`/incidents/${incidentId}/reject`, token, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });
}

export function verifyIncident(token: string, incidentId: string) {
  return apiRequest<IncidentDetail>(`/incidents/${incidentId}/verify`, token, {
    method: "POST",
  });
}

/**
 * Subscribe to SSE events using authenticated `fetch` streaming so Bearer tokens
 * are sent in headers (never leaked in URL query strings).
 */
export function subscribeIncidentEvents(
  token: string,
  incidentId: string,
  follow: boolean,
  onEvent: (ev: LiveSSEEvent) => void,
  onError?: (err: unknown) => void
): () => void {
  const controller = new AbortController();

  (async () => {
    try {
      const res = await fetch(
        `${API_BASE}/incidents/${incidentId}/events?follow=${follow ? "true" : "false"}`,
        {
          headers: {
            Accept: "text/event-stream",
            Authorization: `Bearer ${token}`,
          },
          signal: controller.signal,
        }
      );
      if (!res.ok || !res.body) {
        throw new Error(`SSE HTTP ${res.status}`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() || "";

        for (const frame of frames) {
          const dataLines = frame
            .split("\n")
            .filter((line) => line.startsWith("data:"))
            .map((line) => line.slice(5).trim());
          if (dataLines.length > 0) {
            try {
              const parsed = JSON.parse(dataLines.join("\n")) as LiveSSEEvent;
              onEvent(parsed);
            } catch {
              // ignore heartbeat/malformed frame
            }
          }
        }
      }
    } catch (err) {
      if ((err as Error)?.name !== "AbortError" && onError) {
        onError(err);
      }
    }
  })();

  return () => controller.abort();
}

export function fetchDemoMonitoringStatus(token: string) {
  return apiRequest<DemoMonitoringStatus>("/demo/monitoring/status", token);
}

export function fetchDemoStatus(token: string) {
  return apiRequest<DemoEnvironmentStatus>("/demo/status", token);
}

export function enableDemoFault(
  token: string,
  payload: {
    service: string;
    fault_type: string;
    delay_ms?: number;
    error_rate?: number;
    reason?: string;
  }
) {
  return apiRequest<Record<string, unknown>>("/demo/faults/enable", token, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function disableDemoFault(
  token: string,
  payload: {
    service: string;
    fault_type?: string | null;
    reason?: string;
  }
) {
  return apiRequest<Record<string, unknown>>("/demo/faults/disable", token, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function triggerDemoTrafficBurst(
  token: string,
  payload: { requests: number; write_ratio: number }
) {
  return apiRequest<{
    gateway: string;
    requests: number;
    succeeded: number;
    failed: number;
    sample_errors: string[];
  }>("/demo/traffic/burst", token, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function fetchDemoLogs(token: string, service: string, limit: number = 30) {
  return apiRequest<DemoLogsResponse>(
    `/demo/logs?service=${encodeURIComponent(service)}&limit=${limit}`,
    token
  );
}
