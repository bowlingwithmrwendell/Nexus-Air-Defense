"""HZ-2 (#380), TC-G-05: CA down and a batch of certificates that expire the same day.

Flow (catalog): block the certificate authority; separately issue a batch of certificates that
expire the same day; read the warnings and the renewal attempts.
Pass: warnings well ahead of expiry; renewal retried; no mass lockout. And nothing loosened:
an expired certificate is still refused while the CA is down.

    pytest tests/test_hz2_ca_down.py                    # reference model (nexus_harness/sim/renewal.py)
    pytest --target=services tests/test_hz2_ca_down.py  # the real Rust code: nexus-renewal-drill

The same scenarios run on both; on services the model and the Rust code must also agree event
for event. The virtual clock covers 35 days in well under a second. The X.509 side (real test-CA
cards, the core's card check, a returned certificate checked before use, a stale revocation
list) is proven in crates/cert-renewal/tests/tc_g_05.rs.

Synthetic data only (G-2 R-3): certificate records with made-up holders; no key, no network.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable

import pytest

from nexus_harness.sim import renewal

REPO_ROOT = Path(__file__).resolve().parents[2]
MIN, HOUR, DAY = renewal.MINUTE, renewal.HOUR, renewal.DAY
EXPIRY_DAY = 1_799_971_200_000          # 2027-01-15 00:00 UTC
BATCH = 50
REVOKED = "op-49"

Engine = Callable[[dict[str, Any]], list[dict[str, Any]]]


def _drill_path() -> Path:
    return Path(os.environ.get("NEXUS_BIN_DIR", REPO_ROOT / "target" / "debug")) / "nexus-renewal-drill"


def _drill(scenario: dict[str, Any]) -> list[dict[str, Any]]:
    out = subprocess.run([str(_drill_path())], input=json.dumps(scenario), capture_output=True,
                         text=True, timeout=120, env={"PATH": os.environ.get("PATH", "")})
    assert out.returncode == 0, out.stderr
    return [json.loads(line) for line in out.stdout.splitlines()]


@pytest.fixture
def engine(request: pytest.FixtureRequest) -> Engine:
    kind = request.config.getoption("--target")
    if kind == "sim":
        return renewal.run
    if kind == "services":
        if not _drill_path().is_file():
            msg = f"HZ-2 drill {_drill_path()} not built (cargo build -p nexus-cert-renewal)"
            if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
                pytest.fail(msg)
            pytest.skip(msg)
        return _drill
    pytest.skip(f"{kind} target cannot run this yet: CA block hook and renewal event stream")


def scenario(seed: int, ca_down: list[list[int]], until: int) -> dict[str, Any]:
    """50 certificates that all expire on 2027-01-15, between 08:00 and 13:43 UTC; one revoked."""
    certs = [{"id": f"op-{i:02d}", "not_after_ms": EXPIRY_DAY + 8 * HOUR + i * 7 * MIN,
              "revoked": f"op-{i:02d}" == REVOKED} for i in range(BATCH)]
    first, last = certs[0]["not_after_ms"], certs[-1]["not_after_ms"]
    return {"seed": seed, "start_ms": first - 35 * DAY, "until_ms": until, "step_ms": 5 * MIN,
            "lifetime_ms": 365 * DAY, "ca_down": ca_down, "certs": certs,
            "checks_at": [first - 1000, last + 1000]}


def of(events: list[dict[str, Any]], kind: str, **where: Any) -> list[dict[str, Any]]:
    return [e for e in events if e["kind"] == kind and all(e.get(k) == v for k, v in where.items())]


def tiers(events: list[dict[str, Any]]) -> list[str]:
    return [f"{a['level']} {a['priority']}" if "priority" in a else a["level"] for a in of(events, "alert")]


def checks_at(events: list[dict[str, Any]], t: int) -> dict[str, str]:
    return {e["cert"]: e["result"] for e in of(events, "check") if e["t_ms"] == t}


def assert_backoff(events: list[dict[str, Any]], policy: dict[str, int]) -> int:
    """Every retry inside d/2..=d for d = 1, 2, 4 … min capped at 60 min; jittered; logged.
    Returns the longest gap between two attempts while the CA was down."""
    failed = of(events, "cert_renewal_attempt", result="CA_UNREACHABLE")
    assert len(failed) > 100, f"only {len(failed)} retries"
    gaps = [b["t_ms"] - a["t_ms"] for a, b in zip(failed, failed[1:])]
    for a, gap in zip(failed, gaps):
        assert gap == a["backoff_ms"], "retried at a time other than the one logged"
    for a in failed:
        d = min(policy["backoff_cap_ms"], policy["backoff_base_ms"] << (a["failures_in_a_row"] - 1))
        assert d // 2 <= a["backoff_ms"] <= d, a
    capped = {a["backoff_ms"] for a in failed if a["backoff_ms"] >= policy["backoff_cap_ms"] // 2}
    assert len(capped) > 50, "retries at the cap are not jittered"
    assert [a["backoff_ms"] for a in failed[:3]] < [policy["backoff_cap_ms"] // 2] * 3, "no fast first retries"
    return max(gaps)


def test_policy_matches_the_documented_numbers(engine, cfg):
    """The engine's policy is the one in config/targets.yaml and ADR-018."""
    c = cfg["cert_renewal"]
    p = engine(scenario(1, [], EXPIRY_DAY - 40 * DAY))[0]
    assert p["kind"] == "policy"
    assert p["renew_before_ms"] == c["renew_before_days"] * DAY
    assert p["spread_ms"] == c["spread_days"] * DAY
    assert p["advisory_left_ms"] == c["first_warning_days_min"] * DAY
    assert p["p1_left_ms"] == c["p1_days"] * DAY
    assert (p["backoff_base_ms"], p["backoff_cap_ms"]) == (c["backoff_base_s"] * 1000, c["backoff_cap_s"] * 1000)
    assert [p["fail_advisory_ms"], p["fail_caution_ms"], p["fail_warning_ms"]] == \
        [h * HOUR for h in c["escalate_after_h"]]
    assert 60_000 // p["spacing_ms"] == c["renewals_per_min_max"]


@pytest.mark.case("TC-G-05")
def test_ca_blocked_for_25_days_then_back_no_mass_lockout(engine, cfg, ev):
    """CA blocked from 35 to 10 days before a same-day batch expires (25 days; renewal starts at
    30 days, so attempts fail for about 20 days)."""
    c = cfg["cert_renewal"]
    runs = []
    for seed in (1, 2, 3):                      # plan exit criteria: 3 runs, worst reported
        s = scenario(seed, [[0, EXPIRY_DAY - 10 * DAY]], EXPIRY_DAY + DAY)
        events = engine(s)
        policy = events[0]
        first, last = s["certs"][0]["not_after_ms"], s["certs"][-1]["not_after_ms"]

        # Renewal starts in its window (30 days ahead, spread over 7), not before.
        attempts = of(events, "cert_renewal_attempt")
        assert first - c["renew_before_days"] * DAY <= attempts[0]["t_ms"] <= first - 23 * DAY
        max_gap = assert_backoff(events, policy)

        # Warnings well ahead, escalating with the failures, never quieter.
        alerts = of(events, "alert")
        lead_days = (first - alerts[0]["t_ms"]) / DAY
        assert lead_days >= c["first_warning_days_min"]
        assert tiers(events) == ["ADVISORY", "CAUTION P3", "WARNING P2"]
        assert "MASS_EXPIRY" in alerts[0]["reasons"]
        assert "CA_UNREACHABLE" in alerts[1]["reasons"] and "CA_UNREACHABLE" in alerts[2]["reasons"]
        assert alerts[1]["t_ms"] - attempts[0]["t_ms"] >= 24 * HOUR

        # Back: every good certificate renewed, 6 s apart at most 10 a minute, well before expiry.
        back = EXPIRY_DAY - 10 * DAY
        renewed = of(events, "cert_renewal_attempt", result="RENEWED")
        assert len(renewed) == BATCH - 1
        assert all(b["t_ms"] - a["t_ms"] >= policy["spacing_ms"] for a, b in zip(renewed, renewed[1:]))
        recovery_ms = renewed[-1]["t_ms"] - back
        assert recovery_ms <= policy["backoff_cap_ms"] + BATCH * policy["spacing_ms"]
        assert [e["cert"] for e in of(events, "cert_not_renewed")] == [REVOKED]

        # No mass lockout: everyone but the revoked holder is accepted before and after the
        # old expiry; the revoked one is refused throughout.
        before, after = checks_at(events, first - 1000), checks_at(events, last + 1000)
        assert before.pop(REVOKED) == "CARD_CERT_REVOKED"
        assert set(before.values()) == {"ALLOW"}
        assert after.pop(REVOKED) != "ALLOW"
        assert set(after.values()) == {"ALLOW"}, "mass lockout"
        runs.append({"seed": seed, "warning_lead_days": round(lead_days, 2),
                     "failed_attempts": len(of(events, "cert_renewal_attempt", result="CA_UNREACHABLE")),
                     "max_retry_gap_min": round(max_gap / MIN, 1),
                     "recovery_min": round(recovery_ms / MIN, 1), "alerts": tiers(events)})
    ev.record(batch=BATCH, ca_blocked_days=25, runs=runs,
              worst_warning_lead_days=min(r["warning_lead_days"] for r in runs),
              worst_max_retry_gap_min=max(r["max_retry_gap_min"] for r in runs),
              worst_recovery_min=max(r["recovery_min"] for r in runs), locked_out=0)
    ev.events = of(engine(scenario(1, [[0, EXPIRY_DAY - 10 * DAY]], EXPIRY_DAY + DAY)), "alert")


@pytest.mark.case("TC-G-05")
def test_ca_blocked_past_expiry_nothing_is_loosened(engine, ev):
    """CA never comes back: warned, retried, and the certificates are refused once expired."""
    s = scenario(1, [[0, 10**15]], EXPIRY_DAY + DAY)
    events = engine(s)
    policy = events[0]
    first, last = s["certs"][0]["not_after_ms"], s["certs"][-1]["not_after_ms"]
    assert_backoff(events, policy)
    assert tiers(events) == ["ADVISORY", "CAUTION P3", "WARNING P2", "WARNING P1", "WARNING P1"]
    p1 = of(events, "alert", priority="P1")
    assert first - p1[0]["t_ms"] >= policy["p1_left_ms"] - 5 * MIN
    assert "refused until re-issued" in p1[1]["message"]
    before, after = checks_at(events, first - 1000), checks_at(events, last + 1000)
    assert list(before.values()).count("ALLOW") == BATCH - 1
    assert set(after.values()) == {"CARD_CERT_EXPIRED"}, "an expired certificate was accepted"
    assert len(of(events, "cert_not_renewed", reason="EXPIRED")) == BATCH
    assert not of(events, "cert_renewal_attempt", result="RENEWED")
    last_try = of(events, "cert_renewal_attempt")[-1]["t_ms"]
    assert last_try < last, "kept retrying for certificates that had expired"
    ev.record(expired_refused=len(after), p1_lead_h=round((first - p1[0]["t_ms"]) / HOUR, 1),
              alerts=tiers(events))


@pytest.mark.case("TC-G-05")
def test_healthy_ca_spreads_the_same_day_batch(engine, ev):
    """Nothing wrong: the batch is renewed over 7 days, with one heads-up and no warning."""
    s = scenario(1, [], EXPIRY_DAY + DAY)
    events = engine(s)
    renewed = of(events, "cert_renewal_attempt", result="RENEWED")
    assert len(renewed) == BATCH - 1
    times = [e["t_ms"] for e in renewed]
    spread_days = (max(times) - min(times)) / DAY
    assert spread_days >= 5, f"renewals bunched: {spread_days:.1f} days"
    per_day: dict[int, int] = {}
    for t in times:
        per_day[t // DAY] = per_day.get(t // DAY, 0) + 1
    assert max(per_day.values()) <= BATCH // 3, per_day
    assert tiers(events) == ["ADVISORY"]
    assert "MASS_EXPIRY" in of(events, "alert")[0]["reasons"]
    assert not of(events, "cert_renewal_attempt", result="CA_UNREACHABLE")
    ev.record(renewal_spread_days=round(spread_days, 2), most_renewals_in_one_day=max(per_day.values()),
              alerts=tiers(events))


@pytest.mark.case("TC-G-05")
def test_a_late_certificate_is_warned_by_time_left(engine, ev):
    """Tracked with only 9 days left and the CA down: warned by time left, not only by how
    long the CA has failed (CAUTION at once, WARNING at 7 days, P1 at 2 days)."""
    first = EXPIRY_DAY + 8 * HOUR
    s = {"seed": 1, "start_ms": first - 9 * DAY, "until_ms": first - HOUR, "step_ms": 5 * MIN,
         "lifetime_ms": 365 * DAY, "ca_down": [[0, 10**15]],
         "certs": [{"id": "svc-late", "not_after_ms": first, "revoked": False}], "checks_at": []}
    events = engine(s)
    alerts = of(events, "alert")
    assert tiers(events) == ["CAUTION P3", "WARNING P2", "WARNING P1"]
    assert alerts[0]["t_ms"] == s["start_ms"] and alerts[0]["reasons"] == ["EXPIRY_NEAR"]
    assert first - alerts[1]["t_ms"] >= 7 * DAY - 5 * MIN and "EXPIRY_NEAR" in alerts[1]["reasons"]
    assert first - alerts[2]["t_ms"] >= 2 * DAY - 5 * MIN
    ev.record(alerts=tiers(events), lead_days=[round((first - a["t_ms"]) / DAY, 2) for a in alerts])


def test_rust_drill_and_model_agree_event_for_event(engine):
    """Services target: the real Rust code and the reference model give the same events."""
    if engine is renewal.run:
        pytest.skip("needs the Rust drill (--target=services)")
    for s in (scenario(1, [[0, EXPIRY_DAY - 10 * DAY]], EXPIRY_DAY + DAY),
              scenario(2, [[0, 10**15]], EXPIRY_DAY + DAY), scenario(3, [], EXPIRY_DAY + DAY)):
        assert engine(s) == renewal.run(s)
