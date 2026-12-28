"""ASGI entrypoint for `uvicorn api.server:app`."""

from __future__ import annotations

import os
from pathlib import Path

from api.app import create_app
from logging_config import configure_structured_logging


def _load_dotenv_if_present() -> None:
    """Load key=value pairs from project `.env` without overriding explicit shell env vars."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and val != "":
            os.environ.setdefault(key, val)


_load_dotenv_if_present()
configure_structured_logging()
app = create_app(adapter_mode=os.environ.get("ADAPTER_MODE", "simulation"))  # type: ignore[arg-type]
