"""Print or write manual run sheets from the test catalog.

    python -m nexus_harness.runsheets                 # all 59 tests to stdout
    python -m nexus_harness.runsheets --mode manual   # only manual tests
    python -m nexus_harness.runsheets --out runsheets # one Markdown file per test
"""
from __future__ import annotations

import argparse
from pathlib import Path

from .config import MODES, CatalogEntry, catalog

STANDARD_PRE = [
    "Pre-check entry criteria: all nodes HEALTHY, HSM attestation valid, clock skew under 1 ms, "
    "5,000-track replay running. Record the build hash.",
    "Start evidence capture: health-event stream, WORM audit log, console screen recording, T0 marker.",
]
STANDARD_POST = [
    "Verify against the pass check and record PASS or FAIL.",
    "Reset: clear the fault; confirm every node is HEALTHY and the 5,000-track baseline is restored.",
    "Repeat 3 times; report the worst result.",
    "Archive evidence; log a defect for any failure.",
]


def render(e: CatalogEntry) -> str:
    lines = [f"# {e.id} — {e.title}", "", f"**Mode:** {e.mode}"]
    if e.tbd:
        lines.append("**TBD:** no defined expected result yet — record what the system actually does.")
    if e.blocked:
        lines.append(f"**Blocked until answered:** {e.blocked}")
    lines += ["", "## Steps", ""]
    n = 1
    for step in STANDARD_PRE:
        lines.append(f"{n}. {step}")
        n += 1
    for step in e.flow:
        lines.append(f"{n}. **{step}**")
        n += 1
    for step in STANDARD_POST:
        lines.append(f"{n}. {step}")
        n += 1
    lines += ["", "## Pass check", "", e.passes, "", "## Record", "",
              "| Run | Measured | Result | Tester | Date |", "| --- | --- | --- | --- | --- |",
              "| 1 |  |  |  |  |", "| 2 |  |  |  |  |", "| 3 |  |  |  |  |", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=MODES, action="append", help="filter by mode (repeatable)")
    p.add_argument("--out", type=Path, help="write one file per test into this folder")
    args = p.parse_args(argv)
    entries = [e for e in catalog().values() if not args.mode or e.mode in args.mode]
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for e in entries:
            (args.out / f"{e.id}.md").write_text(render(e))
        print(f"wrote {len(entries)} run sheets to {args.out}")
    else:
        print("\n\n".join(render(e) for e in entries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
