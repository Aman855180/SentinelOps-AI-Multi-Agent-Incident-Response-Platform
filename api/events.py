"""
api/events.py
-------------
In-process event bus for real-time agent timeline updates streamed over SSE.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import queue
import threading
from typing import Any, Iterator


class IncidentEventBus:
    """Thread-safe event history + subscriber queues keyed by incident_id."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._history: dict[str, list[dict[str, Any]]] = {}
        self._subscribers: dict[str, list[queue.Queue[Optional[dict[str, Any]]]]] = {}

    def publish(self, incident_id: str, event_type: str, payload: dict[str, Any]) -> None:
        event = {
            "event": event_type,
            "incident_id": incident_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": payload,
        }
        with self._lock:
            self._history.setdefault(incident_id, []).append(event)
            subs = list(self._subscribers.get(incident_id, []))
        for q in subs:
            q.put(event)

    def close_stream(self, incident_id: str) -> None:
        with self._lock:
            subs = list(self._subscribers.get(incident_id, []))
        for q in subs:
            q.put(None)

    def get_history(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history.get(incident_id, []))

    def subscribe_sse(self, incident_id: str, *, include_history: bool = True, follow: bool = False) -> Iterator[str]:
        q: queue.Queue[Optional[dict[str, Any]]] = queue.Queue()
        with self._lock:
            past = list(self._history.get(incident_id, [])) if include_history else []
            if follow:
                self._subscribers.setdefault(incident_id, []).append(q)

        try:
            for item in past:
                yield f"event: {item['event']}\ndata: {json.dumps(item, default=str)}\n\n"
            if not follow:
                return
            while True:
                try:
                    item = q.get(timeout=1.0)
                except queue.Empty:
                    yield ": heartbeat\n\n"
                    continue
                if item is None:
                    break
                yield f"event: {item['event']}\ndata: {json.dumps(item, default=str)}\n\n"
        finally:
            if follow:
                with self._lock:
                    subs = self._subscribers.get(incident_id, [])
                    if q in subs:
                        subs.remove(q)
