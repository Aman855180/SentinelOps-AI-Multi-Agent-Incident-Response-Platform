"""Database models and session factory for demo-ecommerce (PostgreSQL or SQLite)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import os
from typing import Iterator, Optional

from sqlalchemy import DateTime, Float, Integer, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DemoBase(DeclarativeBase):
    pass


class ProductRow(DemoBase):
    __tablename__ = "demo_products"

    sku: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    price_usd: Mapped[float] = mapped_column(Float)
    stock: Mapped[int] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class OrderRow(DemoBase):
    __tablename__ = "demo_orders"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sku: Mapped[str] = mapped_column(String(64), index=True)
    quantity: Mapped[int] = mapped_column(Integer)
    total_usd: Mapped[float] = mapped_column(Float)
    payment_status: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


SEED_PRODUCTS = [
    {"sku": "sku-laptop", "name": "Developer Laptop", "price_usd": 1299.0, "stock": 500},
    {"sku": "sku-headphones", "name": "Studio Headphones", "price_usd": 199.0, "stock": 1000},
    {"sku": "sku-keyboard", "name": "Mechanical Keyboard", "price_usd": 149.0, "stock": 1000},
]


class DemoDatabase:
    def __init__(self, database_url: Optional[str] = None) -> None:
        url = database_url or os.environ.get("DEMO_DATABASE_URL") or "sqlite:///./demo_ecommerce.db"
        self.url = url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine = create_engine(url, connect_args=connect_args, future=True, pool_pre_ping=True)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def init_and_seed(self) -> None:
        DemoBase.metadata.create_all(self.engine)
        with self.session() as db:
            for item in SEED_PRODUCTS:
                existing = db.scalar(select(ProductRow).where(ProductRow.sku == item["sku"]))
                if existing is None:
                    db.add(ProductRow(**item))
            db.commit()

    @contextmanager
    def session(self) -> Iterator[Session]:
        sess = self.SessionLocal()
        try:
            yield sess
        finally:
            sess.close()
