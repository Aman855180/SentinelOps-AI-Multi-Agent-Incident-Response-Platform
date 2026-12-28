"""Controlled, reversible fault-injection management restricted to demo-ecommerce."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import os
import threading
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field

SUPPORTED_FAULTS: tuple[str, ...] = (
    "high_latency",
    "error_500",
    "unavailable",
    "db_degradation",
    "slow_response",
    "load_spike",
)

FaultType = Literal[
    "high_latency",
    "error_500",
    "unavailable",
    "db_degradation",
    "slow_response",
    "load_spike",
]


class FaultCommandRequest(BaseModel):
    fault_type: FaultType
    delay_ms: int = Field(default=1200, ge=0, le=10000)
    error_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    reason: str = Field(default="controlled demo experiment", max_length=256)


class FaultDisableRequest(BaseModel):
    fault_type: Optional[FaultType] = None
    reason: str = Field(default="incident remediation", max_length=256)


class FaultManager:
    """Thread-safe fault registry for a single demo microservice."""

    def __init__(self, service_name: str, telemetry: Any = None) -> None:
        self.service_name = service_name
        self.telemetry = telemetry
        self._lock = threading.Lock()
        self._faults: dict[str, dict[str, Any]] = {
            f: {"enabled": False, "delay_ms": 0, "error_rate": 0.0, "reason": "", "updated_at": None}
            for f in SUPPORTED_FAULTS
        }

    def enable(self, req: FaultCommandRequest) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            entry = {
                "enabled": True,
                "delay_ms": req.delay_ms if req.fault_type in ("high_latency", "slow_response", "db_degradation") else 0,
                "error_rate": req.error_rate if req.fault_type in ("error_500", "db_degradation") else 1.0,
                "reason": req.reason,
                "updated_at": now,
            }
            self._faults[req.fault_type] = entry
        if self.telemetry is not None:
            if req.fault_type == "unavailable":
                self.telemetry.set_up(False)
            self.telemetry.logger.warning(
                "InjectedFault:%s enabled on %s (delay_ms=%s error_rate=%s reason=%s)",
                req.fault_type,
                self.service_name,
                entry["delay_ms"],
                entry["error_rate"],
                req.reason,
                extra={"fault": req.fault_type},
            )
        return self.snapshot()

    def disable(self, fault_type: Optional[str] = None, reason: str = "remediated") -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            targets = [fault_type] if fault_type else list(SUPPORTED_FAULTS)
            for name in targets:
                if name in self._faults:
                    self._faults[name] = {
                        "enabled": False,
                        "delay_ms": 0,
                        "error_rate": 0.0,
                        "reason": reason,
                        "updated_at": now,
                    }
        if self.telemetry is not None:
            if not fault_type or fault_type == "unavailable":
                self.telemetry.set_up(True)
            self.telemetry.mark_sli_window_start()
            self.telemetry.logger.info(
                "FaultCleared:%s on %s (%s)",
                fault_type or "all",
                self.service_name,
                reason,
                extra={"fault": fault_type or "all"},
            )
        return self.snapshot()

    def is_enabled(self, fault_type: str) -> bool:
        with self._lock:
            return bool(self._faults.get(fault_type, {}).get("enabled", False))

    def get(self, fault_type: str) -> dict[str, Any]:
        with self._lock:
            return dict(self._faults.get(fault_type, {"enabled": False}))

    def active_names(self) -> list[str]:
        with self._lock:
            return [name for name, cfg in self._faults.items() if cfg.get("enabled")]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {name: dict(cfg) for name, cfg in self._faults.items()}


def _require_demo_control_auth(
    authorization: Optional[str] = Header(default=None),
    x_demo_control_token: Optional[str] = Header(default=None),
) -> str:
    expected = os.environ.get("DEMO_CONTROL_TOKEN")
    if not expected:
        if os.environ.get("APP_ENV", "development").lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="DEMO_CONTROL_TOKEN is required when APP_ENV=production.",
            )
        expected = "dev-demo-control-token"
    elif (
        os.environ.get("APP_ENV", "development").lower() == "production"
        and expected == "dev-demo-control-token"
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Development DEMO_CONTROL_TOKEN cannot be used when APP_ENV=production.",
        )

    supplied = x_demo_control_token
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()

    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing demo control token.",
        )
    return supplied


def build_fault_router(manager: FaultManager, telemetry: Any, metadata: dict[str, Any]) -> APIRouter:
    """Attach authenticated admin fault-control and inspection endpoints."""
    router = APIRouter(prefix="/admin", tags=["admin"])

    @router.get("/faults")
    def get_faults():
        return {
            "service": manager.service_name,
            "active_faults": manager.active_names(),
            "faults": manager.snapshot(),
        }

    @router.post("/faults/enable")
    def enable_fault(req: FaultCommandRequest, _tok: str = Depends(_require_demo_control_auth)):
        snap = manager.enable(req)
        return {
            "service": manager.service_name,
            "active_faults": manager.active_names(),
            "faults": snap,
        }

    @router.post("/faults/disable")
    def disable_fault(req: FaultDisableRequest, _tok: str = Depends(_require_demo_control_auth)):
        snap = manager.disable(req.fault_type, req.reason)
        return {
            "service": manager.service_name,
            "active_faults": manager.active_names(),
            "faults": snap,
        }

    @router.post("/faults/reset")
    def reset_faults(_tok: str = Depends(_require_demo_control_auth)):
        snap = manager.disable(None, "full service fault reset")
        return {
            "service": manager.service_name,
            "active_faults": manager.active_names(),
            "faults": snap,
        }

    @router.get("/telemetry")
    def get_telemetry_snapshot():
        return {
            **telemetry.get_snapshot(),
            "active_faults": manager.active_names(),
            "metadata": metadata,
        }

    return router
