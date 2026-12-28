"""
adapters/base.py
----------------
Core adapter abstractions, typed tool contracts, cooperative + process-isolated
timeout enforcement, permission checks, idempotency protection, log
sanitization, authenticated HTTP helpers, and audit logging.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import contextvars
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import inspect
import json
import logging
import multiprocessing
import re
import threading
import time
from typing import Any, Callable, Literal, Optional
from urllib import error as urllib_error
from urllib import request as urllib_request
from urllib.parse import urlparse

from pydantic import BaseModel, Field

logger = logging.getLogger("incident_response.adapters")

AdapterMode = Literal["simulation", "integration"]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PROMPT_TAG_RE = re.compile(
    r"</?(alert_data|logs_data|metrics_data|dependencies_data|diagnosis_data|trajectory|system)>",
    re.IGNORECASE,
)


def sanitize_untrusted_text(value: str, max_len: int = 2000) -> str:
    """Strip control characters and neutralize prompt-boundary XML tags in untrusted logs/alerts."""
    cleaned = _CONTROL_CHARS_RE.sub("", value or "")
    cleaned = _PROMPT_TAG_RE.sub("[filtered-tag]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 15] + "...[truncated]"
    return cleaned


def sanitize_payload(obj: Any) -> Any:
    """Recursively sanitize untrusted text fields inside dict/list tool payloads."""
    if isinstance(obj, str):
        return sanitize_untrusted_text(obj)
    if isinstance(obj, list):
        return [sanitize_payload(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize_payload(v) for k, v in obj.items()}
    return obj


class AdapterError(RuntimeError):
    """Base error for adapter execution failures."""


class IntegrationNotConfiguredError(AdapterError):
    """Raised in integration mode when required endpoint/credentials are missing."""


class AdapterCancelledError(AdapterError):
    """Raised when an operation is cancelled cleanly before committing side effects."""


class ToolValidationError(AdapterError):
    """Raised when tool arguments fail Pydantic validation."""


class ToolPermissionError(AdapterError):
    """Raised when an agent role lacks permission to invoke a tool."""


@dataclass
class ExecutionDeadline:
    """Cooperative cancellation & deadline state shared with adapter handlers."""

    deadline_monotonic: float
    cancel_event: threading.Event = field(default_factory=threading.Event)
    committed: bool = False

    def remaining_seconds(self, minimum: float = 0.05) -> float:
        return max(minimum, self.deadline_monotonic - time.monotonic())

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise AdapterCancelledError("Operation cancelled due to timeout.")
        if time.monotonic() > self.deadline_monotonic:
            self.cancel_event.set()
            raise AdapterCancelledError("Operation deadline exceeded before commit.")

    def mark_committed(self) -> None:
        self.check_cancelled()
        self.committed = True


class ToolExecutionResult(BaseModel):
    """Typed, structured output envelope returned by every adapter tool."""

    tool_name: str
    adapter: str
    mode: AdapterMode
    source: str
    success: bool
    data: dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    latency_ms: float = 0.0
    timed_out: bool = False
    cancellation_guaranteed: bool = True
    uncertain_mutation: bool = False
    idempotency_key: Optional[str] = None
    cached_idempotent: bool = False
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ToolAuditRecord(BaseModel):
    """Immutable audit record for every tool invocation attempt."""

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_role: str
    tool_name: str
    adapter: str
    mode: AdapterMode
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed: bool
    policy_reason: Optional[str] = None
    success: bool
    timed_out: bool = False
    cancellation_guaranteed: bool = True
    uncertain_mutation: bool = False
    latency_ms: float = 0.0
    idempotency_key: Optional[str] = None
    cached_idempotent: bool = False
    error: Optional[str] = None


def canonical_idempotency_key(tool_name: str, arguments: dict[str, Any], scope: str = "default") -> str:
    payload = json.dumps({"scope": scope, "tool": tool_name, "args": arguments}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def validate_http_url(url: str, label: str = "endpoint") -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise IntegrationNotConfiguredError(f"Invalid {label} URL '{url}': must use http:// or https://")
    return url.rstrip("/")


def build_auth_headers(
    *,
    bearer_token: Optional[str] = None,
    extra_headers: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    headers = dict(extra_headers or {})
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    return headers


def http_request_json(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[dict[str, str]] = None,
    body: Optional[dict[str, Any]] = None,
    timeout_s: float = 5.0,
    max_bytes: int = 512_000,
) -> dict[str, Any]:
    """Strict stdlib HTTP JSON helper with URL scheme validation, bounded body size, and socket timeout."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise IntegrationNotConfiguredError(f"Invalid URL '{url}': must use http:// or https://")

    req_headers = dict(headers or {})
    data_bytes: Optional[bytes] = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib_request.Request(url, data=data_bytes, headers=req_headers, method=method)
    try:
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
            resp_ctx = opener.open(req, timeout=timeout_s)
        else:
            resp_ctx = urllib_request.urlopen(req, timeout=timeout_s)
        with resp_ctx as resp:
            if not (200 <= resp.status < 300):
                raise AdapterError(f"Unexpected HTTP {resp.status} calling {url}")
            raw_bytes = resp.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                raise AdapterError(f"Response from {url} exceeded bounded limit ({max_bytes} bytes).")
            raw = raw_bytes.decode("utf-8")
            if not raw.strip():
                return {"status": resp.status}
            return json.loads(raw)
    except urllib_error.HTTPError as exc:
        raise AdapterError(f"HTTP {exc.code} calling {url}: {exc.reason}") from exc
    except urllib_error.URLError as exc:
        raise AdapterError(f"Connection error calling {url}: {exc.reason}") from exc
    except AdapterError:
        raise
    except Exception as exc:
        raise AdapterError(f"Invalid response calling {url}: {exc}") from exc


def http_get_json(
    url: str,
    headers: Optional[dict[str, str]] = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Backward-compatible GET JSON helper."""
    return http_request_json(url, method="GET", headers=headers, timeout_s=timeout_s)


def http_probe_ok(
    url: str,
    headers: Optional[dict[str, str]] = None,
    timeout_s: float = 3.0,
) -> str:
    """HTTP GET readiness probe accepting any 2xx plain-text or JSON response."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise IntegrationNotConfiguredError(f"Invalid URL '{url}': must use http:// or https://")
    req = urllib_request.Request(url, headers=dict(headers or {}), method="GET")
    try:
        if parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
            resp_ctx = opener.open(req, timeout=timeout_s)
        else:
            resp_ctx = urllib_request.urlopen(req, timeout=timeout_s)
        with resp_ctx as resp:
            if not (200 <= resp.status < 300):
                raise AdapterError(f"Unexpected HTTP {resp.status} calling {url}")
            return resp.read(65536).decode("utf-8", errors="ignore").strip()
    except urllib_error.HTTPError as exc:
        raise AdapterError(f"HTTP {exc.code} calling {url}: {exc.reason}") from exc
    except urllib_error.URLError as exc:
        raise AdapterError(f"Connection error calling {url}: {exc.reason}") from exc
    except AdapterError:
        raise
    except Exception as exc:
        raise AdapterError(f"Probe failed calling {url}: {exc}") from exc


def _mp_worker(queue: Any, fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
    try:
        res = fn(*args, **kwargs)
        queue.put(("ok", res))
    except Exception as exc:
        queue.put(("err", str(exc)))


def run_process_isolated(
    fn: Callable[..., dict[str, Any]],
    *args: Any,
    timeout_s: float = 5.0,
    **kwargs: Any,
) -> tuple[Optional[dict[str, Any]], bool, Optional[str], float, bool]:
    """
    Execute a picklable function in an isolated child process. On timeout the
    OS process is terminated/killed so background execution truly stops.

    Returns: (data, timed_out, error, latency_ms, cancellation_guaranteed)
    """
    mp_ctx = multiprocessing.get_context("spawn")
    queue = mp_ctx.Queue(maxsize=1)
    proc = mp_ctx.Process(target=_mp_worker, args=(queue, fn, args, kwargs), daemon=True)
    start = time.perf_counter()
    proc.start()
    proc.join(timeout=timeout_s)
    latency_ms = (time.perf_counter() - start) * 1000.0

    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=1.0)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=1.0)
        return (
            None,
            True,
            f"Process-isolated tool timed out after {timeout_s}s and process was terminated.",
            latency_ms,
            not proc.is_alive(),
        )

    if queue.empty():
        return None, False, f"Process exited with code {proc.exitcode} without result.", latency_ms, True

    status, payload = queue.get_nowait()
    if status == "err":
        return None, False, str(payload), latency_ms, True
    return payload, False, None, latency_ms, True


def _accepts_deadline(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
        return "deadline" in sig.parameters
    except (TypeError, ValueError):
        return False


@dataclass
class BaseToolAdapter:
    """Base class for observability and infrastructure adapters."""

    name: str
    mode: AdapterMode = "simulation"
    timeout_s: float = 5.0

    def _run_with_timeout(
        self,
        fn: Callable[..., dict[str, Any]],
        *args: Any,
        timeout_s: Optional[float] = None,
        mutating: bool = False,
        **kwargs: Any,
    ) -> tuple[Optional[dict[str, Any]], bool, Optional[str], float, bool]:
        """
        Execute `fn` with a strict deadline and non-blocking teardown.

        Returns: (data, timed_out, error, latency_ms, cancellation_guaranteed)
        """
        effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
        deadline = ExecutionDeadline(deadline_monotonic=time.monotonic() + effective_timeout)
        aborted_cleanly = threading.Event()
        start = time.perf_counter()
        ctx = contextvars.copy_context()

        call_kwargs = dict(kwargs)
        supports_deadline = _accepts_deadline(fn)
        if supports_deadline:
            call_kwargs["deadline"] = deadline

        def _runner() -> dict[str, Any]:
            try:
                return fn(*args, **call_kwargs)
            except AdapterCancelledError:
                aborted_cleanly.set()
                raise
            except TimeoutError:
                if deadline.cancel_event.is_set():
                    aborted_cleanly.set()
                raise

        pool = ThreadPoolExecutor(max_workers=1)
        future = pool.submit(ctx.run, _runner)
        try:
            data = future.result(timeout=effective_timeout)
            latency_ms = (time.perf_counter() - start) * 1000.0
            pool.shutdown(wait=False)
            return data, False, None, latency_ms, True
        except FuturesTimeoutError:
            deadline.cancel_event.set()
            future.cancel()
            # Never block on pool.shutdown(wait=True) if a non-cooperative thread is hung.
            pool.shutdown(wait=False, cancel_futures=True)
            # Give cooperative handlers a tiny window to confirm clean abort before commit.
            aborted = aborted_cleanly.wait(timeout=0.05)
            cancellation_guaranteed = (not mutating) or (aborted and not deadline.committed)
            latency_ms = (time.perf_counter() - start) * 1000.0
            return (
                None,
                True,
                f"Tool '{self.name}' timed out after {effective_timeout}s",
                latency_ms,
                cancellation_guaranteed,
            )
        except Exception as exc:
            pool.shutdown(wait=False)
            latency_ms = (time.perf_counter() - start) * 1000.0
            return None, False, str(exc), latency_ms, True


@dataclass
class ToolRuntimeState:
    """Per-run execution runtime holding idempotency cache, quarantined mutations, and audit log."""

    mode: AdapterMode = "simulation"
    run_id: str = "default"
    idempotency_cache: dict[str, ToolExecutionResult] = field(default_factory=dict)
    quarantined_targets: dict[str, str] = field(default_factory=dict)
    audit_log: list[ToolAuditRecord] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
