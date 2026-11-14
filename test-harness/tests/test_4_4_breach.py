"""Section 4.4 Security Breach Containment Protocol.

Containment, in the blueprint's order: revoke short-lived tokens, micro-segment the host,
snapshot volatile memory, P1 alert to Security Operations and ATC Shift Supervisors.
"""
from __future__ import annotations

import pytest

from nexus_harness.schemas import assert_valid

AUDIENCE = {"Security Operations", "ATC Shift Supervisors"}


def _containment(t, after: int, host: str) -> dict:
    """Everything the containment sequence should have produced for `host` since `after`."""
    contained = t.log.first("contained", after=after, where=lambda e: e.source == host)
    alert = t.log.first("alert", after=after, where=lambda e: e.data["priority"] == "P1")
    audits = [e.data["payload"] for e in t.log.select("audit", after=after)]
    return {"contained": contained, "alert": alert, "audits": audits, "snapshot": t.snapshot(host)}


def _assert_full_containment(t, c: dict, host: str) -> None:
    assert c["contained"] is not None, f"no containment for {host}"
    assert c["snapshot"] and c["snapshot"]["complete"], "no forensic snapshot"
    assert c["alert"] is not None and AUDIENCE <= set(c["alert"].data["audience"])
    quarantine = [a for a in c["audits"] if a["decision"] == "QUARANTINE" and a["resource"] == host]
    assert quarantine, "no QUARANTINE audit record"
    for a in c["audits"]:
        assert_valid("security.audit.v1", a)


@pytest.mark.case("TC-4.4-01")
def test_invalid_mtls_certificate(make_target, ev):
    t = make_target()
    host = t.standby
    results = {}
    for label, cert in {
        "expired": t.issue_cert(host, valid_ms=-1000),
        "self_signed": t.issue_cert(host, issuer=f"CN={host}"),
    }.items():
        t0 = t.now
        results[label] = t.connect(cert)
        c = _containment(t, t0, host)
        _assert_full_containment(t, c, host)
        t.wait(10)
    ev.record(connected=results)
    assert not any(results.values()), "a node with an invalid certificate was let in"


@pytest.mark.case("TC-4.4-02")
def test_failed_continuous_verification(make_target, cfg, ev):
    t = make_target()
    ttl = cfg["security"]["token_ttl_minutes"] * 60_000
    stale = t.issue_token("op.chen")
    t.wait(ttl + 1000, step=1000)
    d_expired = t.request(stale)
    fresh = t.issue_token("op.okafor")
    d_posture = t.request(fresh, posture_ok=False)
    d_good = t.request(t.issue_token("op.reyes"))
    q = t.log.select("session_quarantined")
    ev.record(expired_token=d_expired, bad_posture=d_posture, control_request=d_good,
              quarantined_sessions=[e.data["principal"] for e in q])
    assert d_expired == "QUARANTINE" and d_posture == "QUARANTINE"
    assert d_good == "ALLOW", "a valid request was refused (control)"


@pytest.mark.case("TC-4.4-03")
def test_unauthorized_binary(make_target, ev):
    t = make_target()
    host = t.standby
    t0 = t.now
    executed = t.run_binary(host, signed=False)
    c = _containment(t, t0, host)
    ev.record(executed=executed, indicators=c["contained"].data["indicators"] if c["contained"] else None)
    assert not executed
    _assert_full_containment(t, c, host)
    assert t.run_binary(host, signed=True), "a signed binary was blocked (control)"


@pytest.mark.case("TC-4.4-04")
def test_token_revocation(make_target, ev):
    t = make_target()
    host = t.standby
    tokens = [t.issue_token("svc:deploy") for _ in range(3)]
    bystander = t.issue_token("op.reyes")
    assert all(t.request(tok) == "ALLOW" for tok in tokens)
    t.run_binary(host, signed=False)                 # triggers containment for svc:deploy
    services = ("track-api", "config-api", "console-api")
    reuse = {f"{tok}@{svc}": t.request(tok, service=svc) for tok in tokens for svc in services}
    ev.record(revoked_tokens=len(tokens), reuse_results=reuse, bystander=t.request(bystander))
    assert all(v == "QUARANTINE" for v in reuse.values()), "a revoked token still worked"
    assert t.request(bystander) == "ALLOW", "containment revoked an uninvolved principal's token"


@pytest.mark.case("TC-4.4-05")
def test_micro_segmentation(make_target, ev):
    t = make_target()
    bad = t.standby
    t.run_binary(bad, signed=False)
    others = [h for h in t.hosts() if h != bad]
    to_bad = {h: t.probe(h, bad) for h in others}
    from_bad = {h: t.probe(bad, h) for h in others}
    between = {f"{a}->{b}": t.probe(a, b) for a in others for b in others if a != b}
    ev.record(to_quarantined=to_bad, from_quarantined=from_bad, neighbors=between)
    assert not any(to_bad.values()) and not any(from_bad.values()), "quarantined host still reachable"
    assert all(between.values()), "containment cut off a healthy neighbor"


@pytest.mark.case("TC-4.4-07")
def test_alert_routing(make_target, ev):
    t = make_target()
    host = t.standby
    t0 = t.now
    t.run_binary(host, signed=False)
    alert = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1")
    ev.record(audience=alert.data["audience"] if alert else None,
              trigger_to_alert_ms=alert.t_ms - t0 if alert else None)
    ev.require_signoff("Security Operations confirmed receipt and time",
                       "ATC Shift Supervisor confirmed receipt and time")
    assert alert is not None and AUDIENCE <= set(alert.data["audience"])


@pytest.mark.case("TC-4.4-08")
def test_audit_trail(make_target, ev):
    t = make_target()
    t.connect(t.issue_cert(t.standby, valid_ms=-1))
    t.request(t.issue_token("op.chen"), posture_ok=False)
    t.run_binary(t.standby, signed=False)
    entries = t.audit_log()
    for e in entries:
        assert_valid("security.audit.v1", e)
    edited = t.audit_log_edit(0)
    ev.record(entries=len(entries), edit_accepted=edited, chain_intact=t.audit_log_verified())
    assert entries, "WORM log is empty"
    assert all(e["actor"]["principal_id"] and e["action"] and e["decision"] and e["automated_response_taken"]
               for e in entries)
    assert not edited, "WORM log accepted an edit"
    assert t.audit_log_verified(), "WORM hash chain broken"


@pytest.mark.case("TC-4.4-09")
def test_breach_on_primary_edge_host(make_target, cfg, ev):
    t = make_target()
    host = t.primary
    start_s = t.now // 1000
    t0 = t.now
    t.run_binary(host, signed=False)
    t.wait(2000)
    c = _containment(t, t0, host)
    take = t.log.first("takeover", after=t0)
    rate = t.update_rate_hz(start_s + 1, t.now // 1000)
    ev.record(takeover_ms=take.t_ms - t0 if take else None, new_primary=t.vip_owner, track_update_hz=rate)
    ev.require_signoff("Tester watched tracking continue on the console")
    _assert_full_containment(t, c, host)
    assert take is not None and t.vip_owner != host, "no N+1 failover off the breached primary"
    assert take.t_ms - t0 <= cfg["n_plus_1"]["takeover_ms_max"]
    assert t.telemetry_check()["duplicates"] == 0
