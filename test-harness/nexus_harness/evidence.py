"""Repetition, worst-case reporting and evidence archiving (plan exit criteria)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import ROOT, catalog, targets

EVIDENCE_DIR = Path(os.environ.get("NEXUS_EVIDENCE_DIR", ROOT / "evidence"))
RUN_ID = os.environ.get("NEXUS_RUN_ID", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))


def repetitions() -> int:
    return int(targets()["run"]["repetitions"])


def worst_case(measure: Callable[[int], float], reps: int | None = None) -> tuple[float, list[float]]:
    """Run `measure(run_index)` at least `reps` times; return (worst, all). Higher = worse."""
    values = [float(measure(i)) for i in range(reps or repetitions())]
    return max(values), values


@dataclass
class Evidence:
    test_id: str
    test_name: str = ""
    measurements: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    signoff: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def record(self, **kw: Any) -> None:
        self.measurements.update(kw)

    def require_signoff(self, *checks: str) -> None:
        """Hybrid tests: what the tester must still confirm before the case counts as passed."""
        self.signoff.extend(checks)

    def write(self, outcome: str) -> Path:
        entry = catalog()[self.test_id]
        out_dir = EVIDENCE_DIR / RUN_ID
        out_dir.mkdir(parents=True, exist_ok=True)
        status = outcome
        if outcome == "passed" and self.signoff:
            status = "automated-passed, awaiting tester sign-off"
        doc = {
            "test_id": self.test_id,
            "test": self.test_name,
            "title": entry.title,
            "mode": entry.mode,
            "status": status,
            "expected": entry.passes,
            "measurements": self.measurements,
            "signoff_required": self.signoff,
            "notes": self.notes,
            "events": self.events,
        }
        # Several tests can prove one case (SC-1: one edge, ten edges, headroom); each keeps
        # its own file instead of overwriting the first.
        path = out_dir / f"{self.test_id}.json"
        n = 2
        while path.exists():
            path = out_dir / f"{self.test_id}--{n}.json"
            n += 1
        path.write_text(json.dumps(doc, indent=2, default=str))
        return path
