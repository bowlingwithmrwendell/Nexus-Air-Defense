"""Sprint 3 demo: "an isolated edge is safe to operate", run live against the real edge service.

    cargo build --workspace --features nexus-edge/harness,nexus-core/harness
    python -m nexus_harness.demo_sprint3              # narrated, plain English
    python -m nexus_harness.demo_sprint3 --json out.json   # also writes the evidence

Every number printed is measured from the running service on this run. Nothing is canned.
The demo exits non-zero if any step does not behave as Sprint 3 promises, so it doubles as
an acceptance check.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from .services import ServicesTarget

OPERATOR, REMOTE, LATE = "op.alvarez", "op.remote", "op.late"


class Demo:
    def __init__(self) -> None:
        self.t = ServicesTarget()
        self.steps: list[dict[str, Any]] = []
        self.failed = False

    def step(self, title: str, plain: str, ok: bool, **facts: Any) -> None:
        mark = "PASS" if ok else "FAIL"
        self.failed |= not ok
        self.steps.append({"step": len(self.steps) + 1, "title": title, "plain_english": plain,
                           "result": mark, **facts})
        print(f"\n[{mark}] {len(self.steps)}. {title}")
        print(f"       {plain}")
        for k, v in facts.items():
            print(f"       · {k}: {v}")

    def run(self) -> int:
        t = self.t
        print("Nexus Air Defense, Sprint 3 demo: an isolated edge is safe to operate")
        print("Live against the real edge service (harness build). Times are measured on this run.")

        # 1. Normal operation
        a, b = t.edge_login(OPERATOR), t.edge_login(REMOTE, local=False)
        c = t.edge_control(OPERATOR)
        self.step("Normal operation",
                  "An operator at the site console and a remote operator both sign in with tokens "
                  "from the command core. The site operator can take control actions.",
                  a == b == c == "ALLOW",
                  site_sign_in=a, remote_sign_in=b, site_control=c, link=t.edge_status)

        t0 = t.now
        t.wait(1000)
        before = t.display_rate_hz(t0, t0 + 1000)

        # 2. The link to the core is cut
        t_cut = t.now
        t.cut_backhaul()
        t.wait(300)
        iso = t.first_status("ISOLATED", after=t_cut)
        ro = t.log.first("sessions_read_only", after=t_cut)
        iso_ms = iso.t_ms - t_cut if iso else None
        ro_ms = ro.t_ms - t_cut if ro else None
        mode_cut = t.edge_session_mode(OPERATOR)
        self.step("The link to the command core is cut",
                  "The edge notices on its own and cuts itself off. In the same moment every "
                  "session at the site becomes view-only and the remote session is ended.",
                  iso is not None and ro is not None and iso_ms <= 100 and ro_ms <= 100
                  and mode_cut == "READ_ONLY" and t.edge_session_mode(REMOTE) is None,
                  isolated_after_ms=iso_ms, read_only_after_ms=ro_ms, limit_ms=100,
                  site_session_mode=mode_cut,
                  now_view_only=ro.data["read_only"] if ro else None,
                  ended=ro.data["ended"] if ro else None)

        # 3. Nobody keeps control the core cannot verify
        ctrl = t.edge_control(OPERATOR)
        why = t.log.select("audit")[-1].data["payload"]["threat_indicators"]
        late = t.edge_login(LATE)
        why_late = t.log.select("audit")[-1].data["payload"]["threat_indicators"]
        self.step("Nobody keeps control the core cannot verify",
                  "The site operator's control action is refused, and a new sign-in is refused "
                  "too: the edge never accepts a login it cannot check with the core.",
                  ctrl == "DENY" and why == ["SESSION_READ_ONLY"]
                  and late == "DENY" and why_late == ["NO_CACHED_LOGIN"],
                  control=ctrl, reason=why, new_sign_in=late, reason_new=why_late)

        # 4. Seeing never stops
        t.wait(1500)
        during = t.display_rate_hz(t_cut, t.now)
        self.step("Seeing never stops",
                  "While control is locked, the console's picture keeps updating at the same "
                  "rate as before the cut (floor: 10 updates a second).",
                  before >= 10 and during >= 10 and during >= 0.9 * before,
                  updates_per_second_before=round(before, 1),
                  updates_per_second_cut_off=round(during, 1), floor=10)

        # 5. The link comes back: no automatic control
        t_back = t.now
        t.restore_backhaul()
        t.wait(400)
        back = t.first_status("HEALTHY", after=t_back)
        mode, ctrl2 = t.edge_session_mode(OPERATOR), t.edge_control(OPERATOR)
        self.step("The link comes back, but control does not come back by itself",
                  "The edge rejoins after the link has been steady, but the operator stays "
                  "view-only until they sign in again at the core.",
                  back is not None and mode == "READ_ONLY" and ctrl2 == "DENY",
                  rejoined_after_ms=(back.t_ms - t_back) if back else None,
                  session_mode=mode, control=ctrl2)

        # 6. A new sign-in restores control
        again = t.edge_login(OPERATOR)
        action = t.log.select("audit")[-1].data["payload"]["action"]
        mode2, ctrl3 = t.edge_session_mode(OPERATOR), t.edge_control(OPERATOR)
        self.step("A fresh sign-in restores control",
                  "The operator signs in again with a new token from the core. Control is back.",
                  again == "ALLOW" and mode2 == "CONTROL" and ctrl3 == "ALLOW",
                  sign_in=again, recorded_as=action, session_mode=mode2, control=ctrl3)

        # 7. Everything was written down, and the record is intact
        log = t.security_log()
        audits = len(t.log.select("audit"))
        self.step("Every step is in the tamper-proof security log",
                  "Every sign-in, refusal, mode change and control attempt above is in the "
                  "security log, chained so any edit would show, and the whole log checks out.",
                  bool(log.get("verified")) and log.get("records") == audits
                  and log.get("checkpoints", 0) >= 2,
                  events_reported=audits, events_in_log=log.get("records"),
                  signed_checkpoints=log.get("checkpoints"), log_verified=log.get("verified"))

        passed = sum(s["result"] == "PASS" for s in self.steps)
        print(f"\nResult: {passed} of {len(self.steps)} steps behaved as Sprint 3 promises.")
        t.close()
        return 1 if self.failed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", help="also write the evidence to this file")
    args = ap.parse_args()
    d = Demo()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    code = d.run()
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"demo": "sprint-3", "run_utc": started, "steps": d.steps,
                       "passed": not d.failed}, f, indent=2)
        print(f"Evidence written to {args.json}")
    return code


if __name__ == "__main__":
    sys.exit(main())
