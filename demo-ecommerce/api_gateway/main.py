"""API Gateway: public edge routing to order, inventory, and payment services."""

from __future__ import annotations

import asyncio
import os
import random
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, Field

from common.faults import FaultManager, build_fault_router
from common.telemetry import ServiceTelemetry, instrument_fastapi


class GatewayOrderRequest(BaseModel):
    sku: str = Field(default="sku-laptop", min_length=1)
    quantity: int = Field(default=1, ge=1, le=20)


def create_api_gateway_app(
    *,
    order_url: Optional[str] = None,
    inventory_url: Optional[str] = None,
    payment_url: Optional[str] = None,
    http_client: Optional[httpx.AsyncClient] = None,
) -> FastAPI:
    ord_base = (order_url or os.environ.get("ORDER_SERVICE_URL") or "http://127.0.0.1:8002").rstrip("/")
    inv_base = (inventory_url or os.environ.get("INVENTORY_SERVICE_URL") or "http://127.0.0.1:8004").rstrip("/")
    pay_base = (payment_url or os.environ.get("PAYMENT_SERVICE_URL") or "http://127.0.0.1:8003").rstrip("/")

    telemetry = ServiceTelemetry("api-gateway")
    faults = FaultManager("api-gateway", telemetry=telemetry)
    telemetry.bind_fault_provider(faults.snapshot)

    app = FastAPI(title="Demo E-Commerce API Gateway", version="1.0.0")
    instrument_fastapi(app, telemetry)
    app.include_router(
        build_fault_router(
            faults,
            telemetry,
            {
                "version": os.environ.get("SERVICE_VERSION", "v1.0.0"),
                "port": 8001,
                "dependencies": ["order-service", "inventory-service"],
            },
        )
    )
    app.state.telemetry = telemetry
    app.state.faults = faults

    async def _guard_gateway(op: str) -> None:
        if faults.is_enabled("unavailable"):
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="api-gateway unavailable")
        lat = faults.get("high_latency")
        if lat.get("enabled"):
            await asyncio.sleep(float(lat.get("delay_ms", 1000)) / 1000.0)
        err = faults.get("error_500")
        if err.get("enabled") and random.random() <= float(err.get("error_rate", 1.0)):
            telemetry.logger.error("GatewayInternalError: injected HTTP 500 during %s", op)
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="api-gateway internal error")

    async def _forward(method: str, url: str, json_body: Optional[dict[str, Any]] = None) -> httpx.Response:
        try:
            if http_client is not None:
                return await http_client.request(method, url, json=json_body, timeout=7.0)
            async with httpx.AsyncClient(trust_env=False) as client:
                return await client.request(method, url, json=json_body, timeout=7.0)
        except httpx.HTTPError as exc:
            telemetry.logger.error("DownstreamTransportError calling %s: %s", url, exc)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Downstream unreachable: {exc}")

    @app.get("/health")
    def health():
        if faults.is_enabled("unavailable"):
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "service": "api-gateway", "active_faults": faults.active_names()},
            )
        return {
            "status": "degraded" if faults.active_names() else "ok",
            "service": "api-gateway",
            "active_faults": faults.active_names(),
        }

    @app.post("/orders", status_code=status.HTTP_201_CREATED)
    async def proxy_create_order(req: GatewayOrderRequest):
        await _guard_gateway("create_order")
        resp = await _forward("POST", f"{ord_base}/orders", json_body=req.model_dump())
        if resp.status_code >= 400:
            telemetry.logger.error("GatewayOrderFailed status=%s detail=%s", resp.status_code, resp.text[:200])
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @app.get("/orders")
    async def proxy_list_orders(limit: int = 20):
        await _guard_gateway("list_orders")
        resp = await _forward("GET", f"{ord_base}/orders?limit={limit}")
        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @app.get("/orders/{order_id}")
    async def proxy_get_order(order_id: str):
        await _guard_gateway("get_order")
        resp = await _forward("GET", f"{ord_base}/orders/{order_id}")
        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @app.get("/inventory")
    async def proxy_list_inventory():
        await _guard_gateway("list_inventory")
        resp = await _forward("GET", f"{inv_base}/inventory")
        if resp.status_code >= 400:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()

    @app.get("/services/status")
    async def cluster_health_overview():
        targets = {
            "api-gateway": "local",
            "order-service": f"{ord_base}/health",
            "payment-service": f"{pay_base}/health",
            "inventory-service": f"{inv_base}/health",
        }
        statuses: dict[str, Any] = {
            "api-gateway": {
                "status": "unhealthy" if faults.is_enabled("unavailable") else ("degraded" if faults.active_names() else "ok"),
                "active_faults": faults.active_names(),
            }
        }
        for svc, url in targets.items():
            if url == "local":
                continue
            try:
                resp = await _forward("GET", url)
                statuses[svc] = resp.json()
            except Exception as exc:
                statuses[svc] = {"status": "unreachable", "error": str(exc)}
        return {"services": statuses}

    return app


app = create_api_gateway_app()
