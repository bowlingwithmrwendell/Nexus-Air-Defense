"""A-11 (#379): roles and attributes beyond operators, on the real edge (FR-3.1, Q4).

Services target only: the real `nexus-edge` in a harness build, its sessions (A-3) and its
security log (A-9). The harness's test core signs people in with a role and a site, as the
core does from a card (`crates/signin`); the edge decides every action with
`nexus_security::authz`. Synthetic people only (G-2 R-3).

| Rule (Q4) | Test |
|---|---|
| operators and supervisors control only their own site's tracks | `test_own_site_only` |
| engineers push configuration (with a co-sign, HZ-3) but never override tracks | `test_engineers_push_configuration_only` |
| no site, or an unknown role, gets nothing | `test_no_site_or_unknown_role_gets_nothing` |
| every refusal audited, in the tamper-proof log | all three |

The full role x action x site matrix (services included) is pinned in
`crates/security/src/authz.rs` and `crates/edge-access/tests/roles.rs`.
"""
from __future__ import annotations

import pytest

from nexus_harness.schemas import assert_valid
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

SITE = "EDGE-US-SW-04"      # the harness edge's site (the test PKI's TEST_SITE)
OTHER = "EDGE-US-SE-02"
TRACK = ["TRACK_OVERRIDE", "TRACK_RECLASSIFY", "ENGAGEMENT_HOLD", "ALERT_ACK"]


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    try:
        yield t
    finally:
        t.close()


def last_audit(t) -> dict:
    ev = t.log.select("audit")[-1].data["payload"]
    assert_valid("security.audit.v1", ev)
    return ev


def refused(t, who: str, action: str, role: str, why: str) -> None:
    assert t.edge_control(who, action) == "DENY", (who, action)
    ev = last_audit(t)
    assert ev["action"] == action and ev["decision"] == "DENY", ev
    assert ev["actor"]["principal_id"] == who and ev["actor"]["role"] == role, ev
    assert ev["threat_indicators"] == [why], ev


def log_is_whole(t) -> None:
    log = t.security_log()
    assert log["verified"] and log["records"] == len(t.log.select("audit")), log


def test_own_site_only(svc):
    for who, role in (("op.alvarez", "operator"), ("sup.okafor", "supervisor")):
        assert svc.edge_login(who, role=role) == "ALLOW"
        for a in TRACK:
            assert svc.edge_control(who, a) == "ALLOW", (who, a)
        refused(svc, who, "CONFIG_PUSH", role, "ROLE_NOT_PERMITTED")
    for who, role in (("op.away", "operator"), ("sup.away", "supervisor")):
        # Another site's card may sign in and see the picture here, but controls nothing.
        assert svc.edge_login(who, role=role, site=OTHER) == "ALLOW"
        assert svc.edge_session_mode(who) == "CONTROL"
        for a in TRACK:
            refused(svc, who, a, role, "SITE_MISMATCH")
    log_is_whole(svc)


def test_engineers_push_configuration_only(svc):
    assert svc.edge_login("eng.ito", role="engineer") == "ALLOW"
    # The role holds the push (not ROLE_NOT_PERMITTED), but HZ-3 (#381) needs both cards for it:
    # without a co-sign it is refused (tests/test_hz3_insider_services.py has the co-signed push).
    assert svc.edge_control("eng.ito", "CONFIG_PUSH") == "DENY"
    ev = last_audit(svc)
    assert ev["actor"]["role"] == "engineer"
    assert ev["threat_indicators"][0] == "CONFIG_PUSH_NOT_COSIGNED", ev
    for a in TRACK:
        refused(svc, "eng.ito", a, "engineer", "ROLE_NOT_PERMITTED")
    assert svc.edge_login("eng.away", role="engineer", site=OTHER) == "ALLOW"
    refused(svc, "eng.away", "CONFIG_PUSH", "engineer", "SITE_MISMATCH")
    log_is_whole(svc)


def test_no_site_or_unknown_role_gets_nothing(svc):
    assert svc.edge_login("op.nosite", site=None) == "ALLOW"
    refused(svc, "op.nosite", "TRACK_OVERRIDE", "operator", "SITE_MISSING")
    assert svc.edge_login("x.admin", role="admin") == "ALLOW"
    refused(svc, "x.admin", "TRACK_OVERRIDE", "admin", "ROLE_UNKNOWN")
    assert svc.edge_login("op.alvarez") == "ALLOW"
    refused(svc, "op.alvarez", "DISABLE_AUDIT", "operator", "ACTION_UNKNOWN")
    log_is_whole(svc)
