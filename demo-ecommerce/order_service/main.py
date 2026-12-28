"""Order Service: creates/retrieves orders, calls inventory and payment services over HTTP."""

from __future__ import annotations

import asyncio
import os
import random
import uuid
from typing import Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, Field
from sqlalchemy import select

from common.database import DemoDatabase, OrderRow
from common.faults import FaultManager, build_fault_router
from common.telemetry import ServiceTelemetry, instrument_fastapi


class CreateOrderRequest(BaseModel):
    sku: str = Field(default="sku-laptop", min_length=1)
    quantity: int = Field(default=1, ge=1, le=20)


def create_order_app(
    *,
    database: Optional[DemoDatabase] = None,
    inventory_url: Optional[str] = None,
    payment_url: Optional[str] = None,
    http_client: Optional[httpx.AsyncClient] = None,
) -> FastAPI:
    db = database or DemoDatabase()
    db.init_and_seed()
    inv_base = (inventory_url or os.environ.get("INVENTORY_SERVICE_URL") or "http://127.0.0.1:8004").rstrip("/")
    pay_base = (payment_url or os.environ.get("PAYMENT_SERVICE_URL") or "http://127.0.0.1:8003").rstrip("/")

    telemetry = ServiceTelemetry("order-service")
    faults = FaultManager("order-service", telemetry=telemetry)
    telemetry.bind_fault_provider(faults.snapshot)

    app = FastAPI(title="Demo Order Service", version="1.0.0")
    instrument_fastapi(app, telemetry)
    app.include_router(
        build_fault_router(
            faults,
            telemetry,
            {
                "version": os.environ.get("SERVICE_VERSION", "v1.0.0"),
                "port": 8002,
                "dependencies": ["inventory-service", "payment-service", "database"],
            },
        )
    )
    app.state.telemetry = telemetry
    app.state.faults = faults
    app.state.db = db

    async def _check_local_faults(op: str) -> None:
        if faults.is_enabled("unavailable"):
            telemetry.logger.error("ServiceUnavailableError: order-service unavailable during %s", op)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="order-service unavailable")

        lat = faults.get("high_latency")
        if lat.get("enabled"):
            await asyncio.sleep(float(lat.get("delay_ms", 1200)) / 1000.0)

        db_deg = faults.get("db_degradation")
        if db_deg.get("enabled"):
            await asyncio.sleep(float(db_deg.get("delay_ms", 700)) / 1000.0)
            if random.random() <= float(db_deg.get("error_rate", 0.5)):
                telemetry.record_db_error()
                telemetry.logger.error("DatabaseConnectionError: order-service DB degradation during %s", op)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Database connection degraded in order-service",
                )

        err = faults.get("error_500")
        if err.get("enabled") and random.random() <= float(err.get("error_rate", 1.0)):
            telemetry.logger.error("OrderInternalError: injected HTTP 500 during %s", op)
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="order-service internal error")

    @app.get("/health")
    def health():
        if faults.is_enabled("unavailable"):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "service": "order-service", "active_faults": faults.active_names()},
            )
        return {
            "status": "degraded" if faults.active_names() else "ok",
            "service": "order-service",
            "active_faults": faults.active_names(),
        }

    @app.post("/orders", status_code=status.HTTP_201_CREATED)
    async def create_order(req: CreateOrderRequest):
        await _check_local_faults("create_order")
        order_id = f"ord-{uuid.uuid4().hex[:10]}"

        async def _call_downstream(client: httpx.AsyncClient):
            inv_resp = await client.post(
                f"{inv_base}/inventory/{req.sku}/reserve",
                json={"quantity": req.quantity, "order_id": order_id},
                timeout=4.0,
            )
            if inv_resp.status_code >= 400:
                telemetry.logger.error(
                    "UpstreamInventoryFailure status=%s body=%s order_id=%s",
                    inv_resp.status_code,
                    inv_resp.text[:200],
                    order_id,
                    extra={"order_id": order_id, "sku": req.sku},
                )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY if inv_resp.status_code >= 500 else inv_resp.status_code,
                    detail=f"Inventory reservation failed: {inv_resp.text}",
                )
            inv_data = inv_resp.json()
            total_usd = round(float(inv_data["unit_price_usd"]) * req.quantity, 2)

            pay_resp = await client.post(
                f"{pay_base}/payments/charge",
                json={"order_id": order_id, "amount_usd": total_usd},
                timeout=6.0,
            )
            if pay_resp.status_code >= 400:
                telemetry.logger.error(
                    "UpstreamPaymentFailure status=%s body=%s order_id=%s",
                    pay_resp.status_code,
                    pay_resp.text[:200],
                    order_id,
                    extra={"order_id": order_id},
                )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY if pay_resp.status_code >= 500 else pay_resp.status_code,
                    detail=f"Payment charge failed: {pay_resp.text}",
                )
            return inv_data, pay_resp.json(), total_usd

        if http_client is not None:
            _, pay_data, total_usd = await _call_downstream(http_client)
        else:
            async with httpx.AsyncClient(trust_env=False) as client:
                _, pay_data, total_usd = await _call_downstream(client)

        with db.session() as sess:
            row = OrderRow(
                id=order_id,
                sku=req.sku,
                quantity=req.quantity,
                total_usd=total_usd,
                payment_status=pay_data.get("status", "approved"),
                status="confirmed",
            )
            sess.add(row)
            sess.commit()

        telemetry.logger.info(
            "Order confirmed order_id=%s sku=%s total=%.2f",
            order_id,
            req.sku,
            total_usd,
            extra={"order_id": order_id, "sku": req.sku},
        )
        return {
            "order_id": order_id,
            "sku": req.sku,
            "quantity": req.quantity,
            "total_usd": total_usd,
            "payment": pay_data,
            "status": "confirmed",
        }

    @app.get("/orders")
    async def list_orders(limit: int = 20):
        await _check_local_faults("list_orders")
        with db.session() as sess:
            rows = list(sess.scalars(select(OrderRow).order_by(OrderRow.created_at.desc()).limit(min(limit, 100))))
            return {
                "orders": [
                    {
                        "order_id": r.id,
                        "sku": r.sku,
                        "quantity": r.quantity,
                        "total_usd": r.total_usd,
                        "payment_status": r.payment_status,
                        "status": r.status,
                        "created_at": r.created_at.isoformat(),
                    }
                    for r in rows
                ]
            }

    @app.get("/orders/{order_id}")
    async def get_order(order_id: str):
        await _check_local_faults(f"get_order:{order_id}")
        with db.session() as sess:
            row = sess.scalar(select(OrderRow).where(OrderRow.id == order_id))
            if row is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Order '{order_id}' not found")
            return {
                "order_id": row.id,
                "sku": row.sku,
                "quantity": row.quantity,
                "total_usd": row.total_usd,
                "payment_status": row.payment_status,
                "status": row.status,
                "created_at": row.created_at.isoformat(),
            }

    return app


app = create_order_app()
