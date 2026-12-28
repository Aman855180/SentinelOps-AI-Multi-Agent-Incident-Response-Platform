"""Real Prometheus exposition metrics and structured JSON logging for demo services."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

_HISTOGRAM_BUCKETS: tuple[float, ...] = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _read_process_memory_bytes() -> int:
    """Read real RSS memory if available on Linux/procfs or fallback to Python tracemalloc/resource."""
    status_path = Path("/proc/self/status")
    if status_path.exists():
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) * 1024
        except Exception:
            pass
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        handle = ctypes.windll.kernel32.GetCurrentProcess()  # type: ignore[attr-defined]
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):  # type: ignore[attr-defined]
            return int(counters.WorkingSetSize)
    except Exception:
        pass
    return 0


class DemoJsonFormatter(logging.Formatter):
    """Formats demo service logs as JSON lines with `service` label and recent buffer capture."""

    def __init__(self, service: str, ring_buffer: deque[dict[str, Any]], lock: threading.Lock) -> None:
        super().__init__()
        self.service = service
        self._ring = ring_buffer
        self._lock = lock

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("method", "path", "status_code", "latency_ms", "fault", "order_id", "sku", "error"):
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = val
        line = json.dumps(payload, default=str)
        with self._lock:
            self._ring.append(payload)
        return line


class ServiceTelemetry:
    """Thread-safe Prometheus metric & structured log tracker for a single microservice."""

    def __init__(self, service_name: str, log_dir: Optional[str] = None, window_seconds: float = 120.0) -> None:
        self.service_name = service_name
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._start_cpu = time.process_time()

        # Counters & recent sliding window for real rate/p99 calculation.
        self._req_counts: dict[tuple[str, str, str], int] = {}
        self._err_counts: dict[tuple[str, str], int] = {}
        self._hist_buckets: dict[tuple[str, str], list[int]] = {}
        self._hist_sums: dict[tuple[str, str], float] = {}
        self._hist_totals: dict[tuple[str, str], int] = {}
        self._recent_events: deque[tuple[float, bool, float]] = deque(maxlen=500)

        self._payment_attempts: dict[str, int] = {"success": 0, "failure": 0}
        self._db_errors: int = 0
        self._service_up: int = 1
        self._active_faults_provider: Optional[Callable[[], dict[str, Any]]] = None

        self._recent_logs: deque[dict[str, Any]] = deque(maxlen=200)
        self.logger = logging.getLogger(f"demo.{service_name}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.logger.handlers.clear()

        formatter = DemoJsonFormatter(service_name, self._recent_logs, self._lock)
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        self.logger.addHandler(stream_handler)

        target_log_dir = log_dir or os.environ.get("DEMO_LOG_DIR")
        if target_log_dir:
            log_path = Path(target_log_dir)
            log_path.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(log_path / f"{service_name}.log", encoding="utf-8")
            file_handler.setFormatter(formatter)
            self.logger.addHandler(file_handler)

    def bind_fault_provider(self, provider: Callable[[], dict[str, Any]]) -> None:
        self._active_faults_provider = provider

    def set_up(self, up: bool) -> None:
        with self._lock:
            self._service_up = 1 if up else 0

    def mark_sli_window_start(self) -> None:
        """Start a fresh sliding SLI window after remediation while keeping cumulative Prometheus counters intact."""
        with self._lock:
            self._recent_events.clear()

    def record_http(self, method: str, path: str, status_code: int, duration_seconds: float) -> None:
        if path in ("/metrics", "/health") or path.startswith("/admin/"):
            # Do not pollute business error_rate / latency SLI windows with scraper or admin probes.
            return
        now = time.monotonic()
        is_error = status_code >= 500
        status_str = str(status_code)
        key_req = (method, path, status_str)
        key_path = (method, path)

        with self._lock:
            self._req_counts[key_req] = self._req_counts.get(key_req, 0) + 1
            if is_error:
                self._err_counts[key_path] = self._err_counts.get(key_path, 0) + 1
            buckets = self._hist_buckets.setdefault(key_path, [0] * len(_HISTOGRAM_BUCKETS))
            for idx, upper in enumerate(_HISTOGRAM_BUCKETS):
                if duration_seconds <= upper:
                    buckets[idx] += 1
            self._hist_sums[key_path] = self._hist_sums.get(key_path, 0.0) + duration_seconds
            self._hist_totals[key_path] = self._hist_totals.get(key_path, 0) + 1
            self._recent_events.append((now, is_error, duration_seconds * 1000.0))

    def record_payment(self, success: bool) -> None:
        with self._lock:
            key = "success" if success else "failure"
            self._payment_attempts[key] = self._payment_attempts.get(key, 0) + 1

    def record_db_error(self) -> None:
        with self._lock:
            self._db_errors += 1

    def get_snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            window = [(ts, err, lat_ms) for (ts, err, lat_ms) in self._recent_events if ts >= cutoff]
            total = len(window)
            errors = sum(1 for _, err, _ in window if err)
            latencies = sorted(lat for _, _, lat in window)
            if latencies:
                p99_idx = min(len(latencies) - 1, max(0, math.ceil(0.99 * len(latencies)) - 1))
                p99_ms = latencies[p99_idx]
            else:
                p99_ms = 0.0
            error_rate_pct = (errors / total * 100.0) if total > 0 else 0.0
            req_rate = total / max(1.0, min(self.window_seconds, max([now - window[0][0], 1.0]) if window else self.window_seconds))
            pay_ok = self._payment_attempts.get("success", 0)
            pay_fail = self._payment_attempts.get("failure", 0)
            pay_total = pay_ok + pay_fail
            pay_fail_pct = (pay_fail / pay_total * 100.0) if pay_total > 0 else 0.0
            return {
                "service": self.service_name,
                "service_up": self._service_up,
                "window_requests": total,
                "window_errors": errors,
                "error_rate_pct": round(error_rate_pct, 2),
                "p99_latency_ms": round(p99_ms, 2),
                "http_request_rate": round(req_rate, 3),
                "payment_attempts_success": pay_ok,
                "payment_attempts_failure": pay_fail,
                "payment_failure_rate_pct": round(pay_fail_pct, 2),
                "db_connection_errors": self._db_errors,
                "recent_logs": list(self._recent_logs)[-25:],
            }

    def render_prometheus(self) -> str:
        svc = _escape_label(self.service_name)
        snap = self.get_snapshot()
        faults = self._active_faults_provider() if self._active_faults_provider else {}
        rss_bytes = _read_process_memory_bytes()
        cpu_secs = max(0.0, time.process_time() - self._start_cpu)

        lines: list[str] = [
            "# HELP service_up Whether the microservice reports healthy (1) or unavailable (0)",
            "# TYPE service_up gauge",
            f'service_up{{service="{svc}"}} {snap["service_up"]}',
            "# HELP error_rate_pct Rolling HTTP 5xx error percentage on business endpoints",
            "# TYPE error_rate_pct gauge",
            f'error_rate_pct{{service="{svc}"}} {snap["error_rate_pct"]}',
            "# HELP p99_latency_ms Rolling 99th percentile latency in milliseconds on business endpoints",
            "# TYPE p99_latency_ms gauge",
            f'p99_latency_ms{{service="{svc}"}} {snap["p99_latency_ms"]}',
            "# HELP http_request_rate Rolling request rate per second",
            "# TYPE http_request_rate gauge",
            f'http_request_rate{{service="{svc}"}} {snap["http_request_rate"]}',
            "# HELP payment_failure_rate_pct Payment transaction failure percentage",
            "# TYPE payment_failure_rate_pct gauge",
            f'payment_failure_rate_pct{{service="{svc}"}} {snap["payment_failure_rate_pct"]}',
            "# HELP db_connection_errors_total Cumulative database degradation/connection errors",
            "# TYPE db_connection_errors_total counter",
            f'db_connection_errors_total{{service="{svc}"}} {snap["db_connection_errors"]}',
            "# HELP process_resident_memory_bytes Process resident memory bytes",
            "# TYPE process_resident_memory_bytes gauge",
            f'process_resident_memory_bytes{{service="{svc}"}} {rss_bytes}',
            "# HELP process_cpu_seconds_total Process user+system CPU seconds",
            "# TYPE process_cpu_seconds_total counter",
            f'process_cpu_seconds_total{{service="{svc}"}} {round(cpu_secs, 4)}',
        ]

        with self._lock:
            lines.append("# HELP http_requests_total Total HTTP requests handled by endpoint and status")
            lines.append("# TYPE http_requests_total counter")
            for (method, path, status), val in sorted(self._req_counts.items()):
                lines.append(
                    f'http_requests_total{{service="{svc}",method="{_escape_label(method)}",'
                    f'path="{_escape_label(path)}",status="{_escape_label(status)}"}} {val}'
                )

            lines.append("# HELP http_request_errors_total Total HTTP 5xx requests")
            lines.append("# TYPE http_request_errors_total counter")
            for (method, path), val in sorted(self._err_counts.items()):
                lines.append(
                    f'http_request_errors_total{{service="{svc}",method="{_escape_label(method)}",'
                    f'path="{_escape_label(path)}"}} {val}'
                )

            lines.append("# HELP http_request_duration_seconds HTTP request duration histogram")
            lines.append("# TYPE http_request_duration_seconds histogram")
            for (method, path), buckets in sorted(self._hist_buckets.items()):
                m_lbl = _escape_label(method)
                p_lbl = _escape_label(path)
                for idx, upper in enumerate(_HISTOGRAM_BUCKETS):
                    lines.append(
                        f'http_request_duration_seconds_bucket{{service="{svc}",method="{m_lbl}",'
                        f'path="{p_lbl}",le="{upper}"}} {buckets[idx]}'
                    )
                tot = self._hist_totals[(method, path)]
                lines.append(
                    f'http_request_duration_seconds_bucket{{service="{svc}",method="{m_lbl}",'
                    f'path="{p_lbl}",le="+Inf"}} {tot}'
                )
                lines.append(
                    f'http_request_duration_seconds_sum{{service="{svc}",method="{m_lbl}",'
                    f'path="{p_lbl}"}} {round(self._hist_sums[(method, path)], 6)}'
                )
                lines.append(
                    f'http_request_duration_seconds_count{{service="{svc}",method="{m_lbl}",'
                    f'path="{p_lbl}"}} {tot}'
                )

            lines.append("# HELP payment_attempts_total Payment attempts by outcome")
            lines.append("# TYPE payment_attempts_total counter")
            for outcome, count in sorted(self._payment_attempts.items()):
                lines.append(f'payment_attempts_total{{service="{svc}",outcome="{outcome}"}} {count}')

        lines.append("# HELP demo_injected_fault_active Active controlled fault injection flag (1=active,0=off)")
        lines.append("# TYPE demo_injected_fault_active gauge")
        for fault_name, info in sorted((faults or {}).items()):
            active = 1 if info.get("enabled") else 0
            lines.append(
                f'demo_injected_fault_active{{service="{svc}",fault="{_escape_label(fault_name)}"}} {active}'
            )

        return "\n".join(lines) + "\n"


def instrument_fastapi(app: FastAPI, telemetry: ServiceTelemetry) -> None:
    """Attach HTTP latency/error instrumentation and `/metrics` endpoint."""

    @app.middleware("http")
    async def _metrics_middleware(request: Request, call_next):
        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            elapsed = time.perf_counter() - start
            telemetry.record_http(request.method, request.url.path, status_code, elapsed)

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=telemetry.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )
