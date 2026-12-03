"""HZ-2 (#380) reference model: certificate renewal while the CA is down (TC-G-05).

Mirrors `crates/cert-renewal` (ADR-019) on a virtual clock, with the same scenario input and
event output as the Rust drill `nexus-renewal-drill`, so one test runs against both:

    pytest tests/test_hz2_ca_down.py                    # this model
    pytest --target=services tests/test_hz2_ca_down.py  # the real Rust code (the drill)

A "certificate" is a record: holder, expiry, serial. The acceptance check keeps the card
check's order: expired first, then revoked. There is no grace period anywhere.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any

MINUTE = 60_000
HOUR = 60 * MINUTE
DAY = 24 * HOUR
MASK = (1 << 64) - 1

PRODUCTION: dict[str, int] = {
    "renew_before_ms": 30 * DAY,
    "spread_ms": 7 * DAY,
    "advisory_left_ms": 21 * DAY,
    "caution_left_ms": 14 * DAY,
    "warning_left_ms": 7 * DAY,
    "p1_left_ms": 2 * DAY,
    "fail_advisory_ms": HOUR,
    "fail_caution_ms": 24 * HOUR,
    "fail_warning_ms": 72 * HOUR,
    "backoff_base_ms": MINUTE,
    "backoff_cap_ms": HOUR,
    "spacing_ms": 6_000,
    "batch_min": 10,
}
TIERS = ("ADVISORY", "CAUTION", "WARNING")


def compressed(factor: int) -> dict[str, int]:
    return {k: (v if k == "batch_min" else max(1, v // max(1, factor))) for k, v in PRODUCTION.items()}


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & MASK
    return h


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & MASK

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        return z ^ (z >> 31)


def backoff_ms(p: dict[str, int], failures: int, rnd: int) -> int:
    d = min(p["backoff_cap_ms"], p["backoff_base_ms"] << min(max(failures - 1, 0), 40))
    half = d // 2
    return (d - half) + rnd % (half + 1)


def date(ms: int) -> str:
    return (_dt.datetime(1970, 1, 1) + _dt.timedelta(days=ms // DAY)).strftime("%Y-%m-%d")


class Renewer:
    def __init__(self, policy: dict[str, int]) -> None:
        self.p = policy
        self.certs: list[dict[str, Any]] = []
        self.next_attempt_ms = 0
        self.failures = 0
        self.failing_since: int | None = None
        self.raised: dict[int, tuple[int, bool]] = {}
        self.expired_raised: set[int] = set()

    def offset(self, cid: str) -> int:
        return fnv1a64(cid.encode()) % self.p["spread_ms"] if self.p["spread_ms"] else 0

    def track(self, cid: str, cert: dict[str, Any]) -> None:
        self.certs.append({"id": cid, "cert": cert, "not_after": cert["not_after_ms"],
                           "renew_at": max(0, cert["not_after_ms"] - self.p["renew_before_ms"]) + self.offset(cid),
                           "state": "PENDING", "attempts": 0})

    def tick(self, now: int, ca, check, jitter: SplitMix64) -> list[dict[str, Any]]:
        ev: list[dict[str, Any]] = []
        for c in self.certs:
            if c["state"] == "PENDING" and now >= c["not_after"]:
                c["state"] = "EXPIRED"
                ev.append({"kind": "cert_not_renewed", "t_ms": now, "cert": c["id"], "reason": "EXPIRED",
                           "not_after_ms": c["not_after"]})
        if now >= self.next_attempt_ms:
            self._attempt(now, ca, check, jitter, ev)
        self._alerts(now, ev)
        return ev

    def _due(self, now: int) -> dict[str, Any] | None:
        due = [c for c in self.certs if c["state"] == "PENDING" and c["renew_at"] <= now]
        return min(due, key=lambda c: (c["not_after"], c["id"])) if due else None

    def _attempt(self, now, ca, check, jitter, ev) -> None:
        while True:
            c = self._due(now)
            if c is None:
                return
            ok, res = check(c["cert"], now)
            if ok:
                holder = res
                break
            if res == "CARD_CERT_REVOKED":
                c["state"] = "REVOKED"
                ev.append({"kind": "cert_not_renewed", "t_ms": now, "cert": c["id"], "reason": "REVOKED"})
            elif res == "CARD_CERT_EXPIRED":
                c["state"] = "EXPIRED"
                ev.append({"kind": "cert_not_renewed", "t_ms": now, "cert": c["id"], "reason": "EXPIRED",
                           "not_after_ms": c["not_after"]})
            elif res == "REVOCATION_LIST_STALE":
                c["attempts"] += 1
                self._failed(now, c, "REVOCATION_LIST_STALE", jitter, ev)
                return
            else:
                c["state"] = "STOPPED"
                ev.append({"kind": "cert_not_renewed", "t_ms": now, "cert": c["id"], "reason": res})
                ev.append(self._stopped(now, c))
        c["attempts"] += 1
        old = c["not_after"]
        outcome, value = ca(c["cert"], now)
        if outcome == "unreachable":
            self._failed(now, c, "CA_UNREACHABLE", jitter, ev)
            return
        self._answered(now, ev)
        if outcome == "refused":
            ev.append({"kind": "cert_renewal_attempt", "t_ms": now, "cert": c["id"], "attempt": c["attempts"],
                       "result": "CA_REFUSED", "reason": value})
            c["state"] = "STOPPED"
            ev.append(self._stopped(now, c))
            return
        new = value
        ok, res = check(new, now)
        if ok and res != holder:
            ok, res = False, "NEW_CERT_DIFFERENT_HOLDER"
        elif ok and new["not_after_ms"] <= old:
            ok, res = False, "NEW_CERT_NOT_LONGER"
        if not ok:
            ev.append({"kind": "cert_renewal_attempt", "t_ms": now, "cert": c["id"], "attempt": c["attempts"],
                       "result": "NEW_CERT_FAILED_CHECKS", "reason": res})
            c["state"] = "STOPPED"
            ev.append(self._stopped(now, c))
            return
        ev.append({"kind": "cert_renewal_attempt", "t_ms": now, "cert": c["id"], "attempt": c["attempts"],
                   "result": "RENEWED", "old_not_after_ms": old, "new_not_after_ms": new["not_after_ms"]})
        c.update(cert=new, not_after=new["not_after_ms"], attempts=0,
                 renew_at=max(0, new["not_after_ms"] - self.p["renew_before_ms"]) + self.offset(c["id"]))

    def _answered(self, now, ev) -> None:
        if self.failing_since is not None:
            ev.append({"kind": "ca_recovered", "t_ms": now, "down_ms": now - self.failing_since,
                       "failed_attempts": self.failures})
            self.failing_since = None
        self.failures = 0
        self.next_attempt_ms = now + self.p["spacing_ms"]

    def _failed(self, now, c, result, jitter, ev) -> None:
        self.failures += 1
        if self.failing_since is None:
            self.failing_since = now
        b = backoff_ms(self.p, self.failures, jitter.next())
        self.next_attempt_ms = now + b
        ev.append({"kind": "cert_renewal_attempt", "t_ms": now, "cert": c["id"], "attempt": c["attempts"],
                   "result": result, "failures_in_a_row": self.failures,
                   "failing_for_ms": now - self.failing_since, "backoff_ms": b,
                   "next_attempt_ms": self.next_attempt_ms})

    def _stopped(self, now, c) -> dict[str, Any]:
        return _alert(now, 2, "P2", f"Certificate renewal stopped for {c['id']}: needs a person "
                      f"(expires {date(c['not_after'])})", {"cert": c["id"], "reason": "RENEWAL_STOPPED"})

    def _alerts(self, now: int, ev: list[dict[str, Any]]) -> None:
        p = self.p
        days: dict[int, list[dict[str, Any]]] = {}
        for c in self.certs:
            if c["state"] == "PENDING":
                days.setdefault(c["not_after"] // DAY, []).append(c)
        for day in sorted(days):
            group = days[day]
            first = min(c["not_after"] for c in group)
            left = max(0, first - now)
            tier, reasons = -1, []
            if left <= p["warning_left_ms"]:
                tier, reasons = 2, reasons + ["EXPIRY_NEAR"]
            elif left <= p["caution_left_ms"]:
                tier, reasons = 1, reasons + ["EXPIRY_NEAR"]
            elif left <= p["advisory_left_ms"]:
                tier, reasons = 0, reasons + ["EXPIRY_NEAR"]
            window_open = any(c["renew_at"] <= now for c in group)
            failing_for = None if self.failing_since is None else now - self.failing_since
            if window_open and failing_for is not None:
                for t, k in ((2, "fail_warning_ms"), (1, "fail_caution_ms"), (0, "fail_advisory_ms")):
                    if failing_for >= p[k]:
                        tier = max(tier, t)
                        reasons.append("CA_UNREACHABLE")
                        break
            if len(group) >= p["batch_min"] and now + p["renew_before_ms"] >= first:
                tier = max(tier, 0)
                reasons.append("MASS_EXPIRY")
            if tier < 0:
                continue
            p1 = tier == 2 and left <= p["p1_left_ms"]
            rank = (tier, p1)
            if day in self.raised and self.raised[day] >= rank:
                continue
            self.raised[day] = rank
            priority = "P1" if p1 else {2: "P2", 1: "P3", 0: ""}[tier]
            ca = (f"; CA unreachable for {failing_for // HOUR} h, retrying"
                  if failing_for is not None and window_open else "")
            ev.append(_alert(now, tier, priority,
                             f"Certificates: {len(group)} expire on {date(first)} (in {left // DAY} days), "
                             f"not yet renewed{ca}",
                             {"expiry_day": date(first), "count": len(group), "reasons": reasons}))
        expired: dict[int, int] = {}
        for c in self.certs:
            if c["state"] == "EXPIRED":
                expired[c["not_after"] // DAY] = expired.get(c["not_after"] // DAY, 0) + 1
        for day in sorted(expired):
            if day not in self.expired_raised:
                self.expired_raised.add(day)
                more = sum(1 for c in self.certs if c["state"] == "PENDING" and c["not_after"] // DAY == day)
                ev.append(_alert(now, 2, "P1", f"Certificates expiring on {date(day * DAY)}: {expired[day]} expired "
                                 f"without renewal, {more} more not yet renewed; each is refused until re-issued",
                                 {"expiry_day": date(day * DAY), "count": expired[day], "more": more,
                                  "reasons": ["EXPIRED"]}))


def _alert(t: int, tier: int, priority: str, message: str, extra: dict[str, Any]) -> dict[str, Any]:
    e: dict[str, Any] = {"kind": "alert", "t_ms": t, "level": TIERS[tier], "source": "cert-renewal",
                         "message": message}
    if priority:
        e["priority"] = priority
    e.update(extra)
    return e


def run(scenario: dict[str, Any]) -> list[dict[str, Any]]:
    """Runs a drill scenario (same JSON as `nexus-renewal-drill`) and returns its events."""
    s = json.loads(json.dumps(scenario))
    p = compressed(s["compress"]) if s.get("compress") else dict(PRODUCTION)
    down = [tuple(w) for w in s.get("ca_down", [])]
    revoked = {f"orig-{c['id']}" for c in s["certs"] if c.get("revoked")}
    issued = 0

    def check(cert: dict[str, Any], now: int) -> tuple[bool, str]:
        if now >= cert["not_after_ms"]:
            return False, "CARD_CERT_EXPIRED"
        if cert["serial"] in revoked:
            return False, "CARD_CERT_REVOKED"
        return True, cert["holder"]

    def ca(cert: dict[str, Any], now: int) -> tuple[str, Any]:
        nonlocal issued
        if any(a <= now < b for a, b in down):
            return "unreachable", "blocked by the drill"
        issued += 1
        return "ok", {"holder": cert["holder"], "serial": f"renewed-{issued}",
                      "not_after_ms": now + s["lifetime_ms"]}

    r = Renewer(p)
    ids = []
    for c in s["certs"]:
        r.track(c["id"], {"holder": c["id"], "serial": f"orig-{c['id']}", "not_after_ms": c["not_after_ms"]})
        ids.append(c["id"])
    checks = sorted(s.get("checks_at", []))
    out: list[dict[str, Any]] = [{"kind": "policy", **p}]
    jitter = SplitMix64(s.get("seed", 1))
    attempts = 0
    t, until, step = s["start_ms"], s["until_ms"], max(1, s["step_ms"])
    while t <= until:
        for e in r.tick(t, ca, check, jitter):
            attempts += e["kind"] == "cert_renewal_attempt"
            out.append(e)
        while checks and checks[0] <= t:
            at = checks.pop(0)
            for cid in ids:
                cert = next(c["cert"] for c in r.certs if c["id"] == cid)
                ok, res = check(cert, at)
                out.append({"kind": "check", "t_ms": at, "cert": cid, "result": "ALLOW" if ok else res})
        nxt = t + step
        if r.next_attempt_ms > t:
            nxt = min(nxt, r.next_attempt_ms)
        if checks:
            nxt = min(nxt, max(checks[0], t + 1))
        t = nxt
    out.append({"kind": "summary", "attempts": attempts, "ca_issued": issued})
    return out
