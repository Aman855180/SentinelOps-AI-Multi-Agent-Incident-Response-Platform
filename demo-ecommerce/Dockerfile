FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY common ./common
COPY api_gateway ./api_gateway
COPY order_service ./order_service
COPY payment_service ./payment_service
COPY inventory_service ./inventory_service
COPY traffic_generator.py ./traffic_generator.py

EXPOSE 8001 8002 8003 8004
