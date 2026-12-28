"""Payment Service: simulated payment charges + controlled latency/error/unavailability faults."""

from __future__ import annotations

import asyncio
import os
import random
import threading
import uuid
from typing import Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from common.faults import FaultManager, build_fault_router
from common.telemetry import ServiceTelemetry, instrument_fastapi


class ChargePaymentRequest(BaseModel):
    order_id: str = Field(min_length=1)
    amount_usd: float = Field(gt=0.0)
    currency: str = Field(default="USD", min_length=3, max_length=3)


def create_payment_app() -> FastAPI:
    telemetry = ServiceTelemetry("payment-service")
    faults = FaultManager("payment-service", telemetry=telemetry)
    telemetry.bind_fault_provider(faults.snapshot)

    stats_lock = threading.Lock()
    stats = {"approved": 0, "failed": 0, "volume_usd": 0.0}

    app = FastAPI(title="Demo Payment Service", version="1.0.0")
    instrument_fastapi(app, telemetry)
    app.include_router(
        build_fault_router(
            faults,
            telemetry,
            {"version": os.environ.get("SERVICE_VERSION", "v1.0.0"), "port": 8003, "dependencies": []},
        )
    )
    app.state.telemetry = telemetry
    app.state.faults = faults

    @app.get("/health")
    def health():
        if faults.is_enabled("unavailable"):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "service": "payment-service", "active_faults": faults.active_names()},
            )
        return {
            "status": "degraded" if faults.active_names() else "ok",
            "service": "payment-service",
            "active_faults": faults.active_names(),
        }

    @app.post("/payments/charge")
    async def charge_payment(req: ChargePaymentRequest):
        if faults.is_enabled("unavailable"):
            telemetry.record_payment(False)
            with stats_lock:
                stats["failed"] += 1
            telemetry.logger.error(
                "ServiceUnavailableError: payment-service unavailable for order %s",
                req.order_id,
                extra={"order_id": req.order_id},
            )
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="payment-service unavailable")

        lat_fault = faults.get("high_latency")
        if lat_fault.get("enabled"):
            delay_s = float(lat_fault.get("delay_ms", 1200)) / 1000.0
            telemetry.logger.warning(
                "PaymentProcessorLatency: delaying charge for order %s by %.2fs",
                req.order_id,
                delay_s,
                extra={"order_id": req.order_id, "fault": "high_latency"},
            )
            await asyncio.sleep(delay_s)

        if faults.is_enabled("load_spike"):
            # Bounded lightweight busy-loop (<25ms) simulating CPU load spike safely.
            x = 0
            for i in range(15000):
                x += i * i

        err_fault = faults.get("error_500")
        if err_fault.get("enabled") and random.random() <= float(err_fault.get("error_rate", 1.0)):
            telemetry.record_payment(False)
            with stats_lock:
                stats["failed"] += 1
            telemetry.logger.error(
                "PaymentGateway500Error: upstream processor failed for order %s amount=%.2f",
                req.order_id,
                req.amount_usd,
                extra={"order_id": req.order_id, "fault": "error_500"},
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Payment processor returned HTTP 500",
            )

        telemetry.record_payment(True)
        with stats_lock:
            stats["approved"] += 1
            stats["volume_usd"] = round(stats["volume_usd"] + req.amount_usd, 2)
        tx_id = f"tx-{uuid.uuid4().hex[:10]}"
        telemetry.logger.info(
            "Payment authorized tx_id=%s order_id=%s amount=%.2f",
            tx_id,
            req.order_id,
            req.amount_usd,
            extra={"order_id": req.order_id},
        )
        return {
            "transaction_id": tx_id,
            "order_id": req.order_id,
            "amount_usd": req.amount_usd,
            "currency": req.currency,
            "status": "approved",
        }

    @app.get("/payments/stats")
    def get_payment_stats():
        with stats_lock:
            return dict(stats)

    @app.get("/payments/probe")
    async def probe_payment_pipeline():
        """Read-only endpoint exercising active payment fault checks for post-remediation SLO verification."""
        if faults.is_enabled("unavailable"):
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="payment-service unavailable")
        lat_fault = faults.get("high_latency")
        if lat_fault.get("enabled"):
            await asyncio.sleep(float(lat_fault.get("delay_ms", 1200)) / 1000.0)
        err_fault = faults.get("error_500")
        if err_fault.get("enabled") and random.random() <= float(err_fault.get("error_rate", 1.0)):
            telemetry.logger.error("PaymentGateway500Error: probe hit injected error_500", extra={"fault": "error_500"})
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Payment probe HTTP 500")
        return {"status": "ok", "service": "payment-service", "active_faults": faults.active_names()}

    return app


app = create_payment_app()
