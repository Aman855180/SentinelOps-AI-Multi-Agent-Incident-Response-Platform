"""Inventory Service: stock checks, reservations, and controlled DB/slow-response faults."""

from __future__ import annotations

import asyncio
import os
import random
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from common.database import DemoDatabase, ProductRow
from common.faults import FaultManager, build_fault_router
from common.telemetry import ServiceTelemetry, instrument_fastapi


class ReserveStockRequest(BaseModel):
    quantity: int = Field(default=1, ge=1, le=50)
    order_id: str = Field(default="unknown", min_length=1)


def create_inventory_app(*, database: Optional[DemoDatabase] = None) -> FastAPI:
    db = database or DemoDatabase()
    db.init_and_seed()
    telemetry = ServiceTelemetry("inventory-service")
    faults = FaultManager("inventory-service", telemetry=telemetry)
    telemetry.bind_fault_provider(faults.snapshot)

    app = FastAPI(title="Demo Inventory Service", version="1.0.0")
    instrument_fastapi(app, telemetry)
    app.include_router(
        build_fault_router(
            faults,
            telemetry,
            {"version": os.environ.get("SERVICE_VERSION", "v1.0.0"), "port": 8004, "dependencies": ["database"]},
        )
    )
    app.state.telemetry = telemetry
    app.state.faults = faults
    app.state.db = db

    async def _maybe_inject_faults(operation: str) -> None:
        if faults.is_enabled("unavailable"):
            telemetry.logger.error("ServiceUnavailableError: inventory-service marked unavailable during %s", operation)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="inventory-service unavailable")

        slow = faults.get("slow_response")
        if slow.get("enabled"):
            delay_s = float(slow.get("delay_ms", 900)) / 1000.0
            telemetry.logger.warning("SlowResponse: delaying %s by %.2fs", operation, delay_s)
            await asyncio.sleep(delay_s)

        high_lat = faults.get("high_latency")
        if high_lat.get("enabled"):
            await asyncio.sleep(float(high_lat.get("delay_ms", 1000)) / 1000.0)

        db_deg = faults.get("db_degradation")
        if db_deg.get("enabled"):
            await asyncio.sleep(float(db_deg.get("delay_ms", 600)) / 1000.0)
            if random.random() <= float(db_deg.get("error_rate", 0.5)):
                telemetry.record_db_error()
                telemetry.logger.error("DatabaseConnectionTimeout: failed acquiring pool connection during %s", operation)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Database connection pool exhausted in inventory-service",
                )

        err = faults.get("error_500")
        if err.get("enabled") and random.random() <= float(err.get("error_rate", 1.0)):
            telemetry.logger.error("InventoryInternalError: injected HTTP 500 during %s", operation)
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Inventory internal failure")

    @app.get("/health")
    def health():
        if faults.is_enabled("unavailable"):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "service": "inventory-service", "active_faults": faults.active_names()},
            )
        return {
            "status": "degraded" if faults.active_names() else "ok",
            "service": "inventory-service",
            "active_faults": faults.active_names(),
        }

    @app.get("/inventory")
    async def list_inventory():
        await _maybe_inject_faults("list_inventory")
        with db.session() as sess:
            rows = list(sess.scalars(select(ProductRow).order_by(ProductRow.sku)))
            return {
                "items": [
                    {"sku": r.sku, "name": r.name, "price_usd": r.price_usd, "stock": r.stock}
                    for r in rows
                ]
            }

    @app.get("/inventory/{sku}")
    async def get_sku(sku: str):
        await _maybe_inject_faults(f"get_sku:{sku}")
        with db.session() as sess:
            row = sess.scalar(select(ProductRow).where(ProductRow.sku == sku))
            if row is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown SKU '{sku}'")
            return {"sku": row.sku, "name": row.name, "price_usd": row.price_usd, "stock": row.stock}

    @app.post("/inventory/{sku}/reserve")
    async def reserve_sku(sku: str, req: ReserveStockRequest):
        await _maybe_inject_faults(f"reserve:{sku}")
        with db.session() as sess:
            row = sess.scalar(select(ProductRow).where(ProductRow.sku == sku))
            if row is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown SKU '{sku}'")
            if row.stock < req.quantity:
                # Replenish demo stock automatically above zero floor or return 409; keep seed high (500-1000).
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Insufficient inventory")
            row.stock -= req.quantity
            sess.commit()
            telemetry.logger.info(
                "Reserved stock sku=%s qty=%s order_id=%s remaining=%s",
                sku,
                req.quantity,
                req.order_id,
                row.stock,
                extra={"sku": sku, "order_id": req.order_id},
            )
            return {
                "sku": row.sku,
                "reserved": req.quantity,
                "remaining_stock": row.stock,
                "unit_price_usd": row.price_usd,
            }

    return app


app = create_inventory_app()
