"""Adapter package exposing dual-mode observability and infrastructure adapters."""

from adapters.base import (
    AdapterCancelledError,
    AdapterError,
    AdapterMode,
    BaseToolAdapter,
    ExecutionDeadline,
    IntegrationNotConfiguredError,
    ToolAuditRecord,
    ToolExecutionResult,
    ToolPermissionError,
    ToolRuntimeState,
    ToolValidationError,
    run_process_isolated,
    sanitize_payload,
    sanitize_untrusted_text,
)
from adapters.registry import AdapterBundle, ToolSpec, create_adapter_bundle

__all__ = [
    "AdapterBundle",
    "AdapterCancelledError",
    "AdapterError",
    "AdapterMode",
    "BaseToolAdapter",
    "ExecutionDeadline",
    "IntegrationNotConfiguredError",
    "ToolAuditRecord",
    "ToolExecutionResult",
    "ToolPermissionError",
    "ToolRuntimeState",
    "ToolSpec",
    "ToolValidationError",
    "create_adapter_bundle",
    "run_process_isolated",
    "sanitize_payload",
    "sanitize_untrusted_text",
]
