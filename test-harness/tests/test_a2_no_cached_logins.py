"""A-2 (#25): no credential is ever cached on an edge node.

These checks drive the real edge sign-in gate (crates/security, `access` module) through
the test-only harness channel. The full scenario test, TC-4.1-05, also runs against the
services once the edge can island on its own (Feature 2); until then it is skipped there
with "backhaul cut" named, and it keeps passing on the simulator.

Needs: cargo build --workspace --features nexus-edge/harness,nexus-core/harness
"""
from __future__ import annotations

import pytest

from nexus_harness import schemas
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported


@pytest.fixture
def edge():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    yield t._need("nexus-edge", "login_gate")
    t.close()


def _login(edge, link: str, local: bool = True, principal: str = "op.alvarez") -> dict:
    return edge.call("login_gate", principal=principal, local=local, link=link)


def test_isolated_on_site_login_is_refused_and_logged(edge):
    r = _login(edge, "isolated", local=True)
    assert r["decision"] == "DENY"
    schemas.assert_valid("security.audit.v1", r["audit"])
    assert r["audit"]["threat_indicators"] == ["NO_CACHED_LOGIN"]
    assert r["audit"]["actor"]["principal_id"] == "op.alvarez"


def test_isolated_remote_login_is_refused_and_logged(edge):
    r = _login(edge, "isolated", local=False, principal="op.remote")
    assert r["decision"] == "DENY"
    schemas.assert_valid("security.audit.v1", r["audit"])
    assert r["audit"]["threat_indicators"] == ["EDGE_ISOLATED_REMOTE"]


def test_connected_login_fails_closed_until_card_sign_in_exists(edge):
    # A-1 adds card sign-in at the core. Until then the edge refuses rather than guess.
    r = _login(edge, "connected")
    assert r["decision"] == "DENY"
    assert r["audit"]["automated_response_taken"] == "LOGIN_REFUSED_FAIL_CLOSED"


def test_earlier_attempts_never_let_a_later_isolated_login_through(edge):
    # If the edge remembered anything from earlier attempts, a repeat could slip through.
    decisions = [_login(edge, link)["decision"] for link in ("connected", "isolated", "isolated", "isolated")]
    assert decisions == ["DENY"] * 4


def test_every_attempt_gets_its_own_audit_record(edge):
    ids = {_login(edge, "isolated")["audit"]["audit_id"] for _ in range(20)}
    assert len(ids) == 20


def test_bad_link_state_is_an_error_not_a_login(edge):
    from nexus_harness.services import ServiceError
    with pytest.raises(ServiceError, match="link must be"):
        edge.call("login_gate", principal="op.alvarez", link="maybe")
