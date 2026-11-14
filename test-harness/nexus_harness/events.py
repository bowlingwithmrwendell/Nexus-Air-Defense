"""Event capture: every status change, failover, alert and audit record a test can assert on."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator

# Simulated runs start at a fixed instant so evidence files are reproducible.
EPOCH = datetime(2026, 11, 14, 0, 0, 0, tzinfo=timezone.utc)


def iso_utc(t_ms: int) -> str:
    """Virtual milliseconds -> ISO-8601 UTC with microseconds (as in the blueprint schemas)."""
    return (EPOCH + timedelta(milliseconds=t_ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def uuid7(t_ms: int | None = None, rand: bytes | None = None) -> str:
    """RFC 9562 UUIDv7 (time-ordered), as the schemas require for event_id / audit_id."""
    if t_ms is None:
        t_ms = int(time.time() * 1000)
    rand = rand if rand is not None else os.urandom(10)
    ts = (int((EPOCH.timestamp() * 1000)) + t_ms) & ((1 << 48) - 1)
    b = bytearray(ts.to_bytes(6, "big") + rand[:10])
    b[6] = 0x70 | (b[6] & 0x0F)          # version 7
    b[8] = 0x80 | (b[8] & 0x3F)          # RFC variant
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


@dataclass(frozen=True)
class Event:
    t_ms: int
    source: str
    kind: str
    data: dict[str, Any] = field(default_factory=dict)


class EventLog:
    """Append-only log with the queries tests need (first event after T0, filtering)."""

    def __init__(self) -> None:
        self._events: list[Event] = []

    def emit(self, t_ms: int, source: str, kind: str, **data: Any) -> Event:
        ev = Event(t_ms, source, kind, data)
        self._events.append(ev)
        return ev

    def __iter__(self) -> Iterator[Event]:
        return iter(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def select(
        self,
        kind: str | None = None,
        source: str | None = None,
        after: int | None = None,
        where: Callable[[Event], bool] | None = None,
    ) -> list[Event]:
        out = []
        for ev in self._events:
            if kind is not None and ev.kind != kind:
                continue
            if source is not None and ev.source != source:
                continue
            if after is not None and ev.t_ms < after:
                continue
            if where is not None and not where(ev):
                continue
            out.append(ev)
        return out

    def first(self, kind: str, **kw: Any) -> Event | None:
        hits = self.select(kind, **kw)
        return hits[0] if hits else None

    def as_dicts(self) -> list[dict[str, Any]]:
        return [{"t_ms": e.t_ms, "source": e.source, "kind": e.kind, **e.data} for e in self._events]
