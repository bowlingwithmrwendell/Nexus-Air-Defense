"""HZ-3 (#381; FR-3.3, TC-G-16): an insider with valid credentials, on the real edge.

Services target only: the real `nexus-edge` in a harness build, its sessions (A-3, A-11), its
co-sign desk (A-5a) and its security log (A-9). The harness plays the core (sign-in tokens with
a role and a site, the CA root and revocation list) and the console's card readers (the
throwaway test cards). Synthetic people only (G-2 R-3).

| Rule (Q5) | Test |
|---|---|
| 5 track overrides in 10 minutes by one person: flagged, one P1, audited | `test_bulk_track_overrides_are_flagged_with_one_p1` |
| any configuration push without a co-sign: refused, flagged, P1, audited | `test_a_configuration_push_needs_a_co_sign` |
| the two-person rule still holds | `test_a_configuration_push_needs_a_co_sign`, `test_the_two_person_rule_while_isolated_still_holds` |
| tunable only through change control (signed configuration) | `test_thresholds_are_tuned_only_by_a_signed_configuration` |

TC-G-16 is hybrid: this automates the red-team actions and the checks of detection and audit;
Security still reviews the records (sign-off). Waiting out a real 10-minute window is proven at
code level (`crates/edge-access/src/insider.rs`, `crates/edge-access/tests/insider.rs`).
"""
from __future__ import annotations

import hashlib

import pytest

from nexus_harness.pki import make_test_pki
from nexus_harness.schemas import assert_valid
from nexus_harness.services import (EDGE_NODE_ID, ServiceError, ServicesTarget, mode_key,
                                    sign_insider)
from nexus_harness.target import Unsupported

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

ENG = "Test Engineer 01"         # the test cards' common names
OPR = "Test Operator 01"
DER = serialization.Encoding.DER
CONFIG = b'{"sensor": "0/1", "gain_db": 3}'     # a synthetic configuration being pushed
DIGEST = hashlib.sha256(CONFIG).hexdigest()


def need(t: ServicesTarget) -> None:
    if "insider_watch" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the HZ-3 insider checks")


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    need(t)
    yield t
    t.close()


class Cards:
    """The test cards, as a card reader would present them."""

    def __init__(self, tmp_path):
        try:
            self.pki = make_test_pki(tmp_path)
        except Unsupported as exc:
            pytest.skip(str(exc))

    def cert(self, name: str) -> bytes:
        return x509.load_pem_x509_certificate(self.pki.cert(name).read_bytes()).public_bytes(DER)

    def crl(self) -> bytes:
        return x509.load_pem_x509_crl(self.pki.crl.read_bytes()).public_bytes(DER)

    def sign(self, name: str, message: bytes) -> bytes:
        key = serialization.load_pem_private_key(self.pki.key(name).read_bytes(), password=None)
        return key.sign(message, ec.ECDSA(hashes.SHA256()))


@pytest.fixture
def cards(tmp_path):
    return Cards(tmp_path)


def audits(t, action: str) -> list[dict]:
    out = [e.data["payload"] for e in t.log.select("audit") if e.data["payload"]["action"] == action]
    for a in out:
        assert_valid("security.audit.v1", a)
    return out


def p1s(t, code: str) -> list[dict]:
    return [e.data for e in t.log.select("alert")
            if e.data.get("priority") == "P1" and e.data.get("code") == code]


def log_is_whole(t) -> None:
    log = t.security_log()
    assert log["verified"] and log["records"] == len(t.log.select("audit")), log


def push(t, cards, *, requester="engineer", cosigner="supervisor", signed_digest=DIGEST,
         principal=ENG):
    c = t.cosign_challenge()
    co_cert = cards.cert(cosigner) if cosigner else b""
    msg = t.config_cosign_message(c, cards.cert(requester), co_cert, signed_digest)
    return t.config_push(principal, c, DIGEST, cards.cert(requester), cards.sign(requester, msg),
                         co_cert or None, cards.sign(cosigner, msg) if cosigner else None)


@pytest.mark.case("TC-G-16")
def test_bulk_track_overrides_are_flagged_with_one_p1(svc, ev):
    t = svc
    th = t.insider_thresholds()
    assert (th["track_overrides"], th["window_s"], th["source"]) == (5, 600, "DEFAULT_Q5"), th
    assert t.edge_login("op.insider") == "ALLOW"
    assert t.edge_login("op.other") == "ALLOW"
    for k in range(4):
        assert t.edge_control_detail("op.insider") == ("ALLOW", []), k
    # Acknowledging alerts is not an override.
    for _ in range(3):
        assert t.edge_control_detail("op.insider", "ALERT_ACK") == ("ALLOW", [])
    assert p1s(t, "BULK_TRACK_OVERRIDE") == []
    # The fifth in 10 minutes: still allowed (an operator may need it), flagged, one P1.
    d, inds = t.edge_control_detail("op.insider", "TRACK_RECLASSIFY")
    assert (d, inds) == ("ALLOW", ["BULK_TRACK_OVERRIDE", "P1_SECURITY_OPERATIONS"])
    d, inds = t.edge_control_detail("op.insider", "ENGAGEMENT_HOLD")
    assert (d, inds) == ("ALLOW", ["BULK_TRACK_OVERRIDE"]), "flagged, no second P1 for the burst"
    alerts = p1s(t, "BULK_TRACK_OVERRIDE")
    assert len(alerts) == 1, alerts
    a = alerts[0]
    assert a["level"] == "WARNING"
    assert a["audience"] == ["Security Operations", "ATC Shift Supervisors"]
    assert a["payload"]["principal"] == "op.insider" and a["payload"]["count"] == 5
    flagged = [x for x in audits(t, "TRACK_RECLASSIFY") + audits(t, "ENGAGEMENT_HOLD")
               if "BULK_TRACK_OVERRIDE" in x["threat_indicators"]]
    assert len(flagged) == 2 and all(x["actor"]["principal_id"] == "op.insider" for x in flagged)
    assert flagged[0]["automated_response_taken"].startswith("P1_RAISED ")
    # Another person is counted apart.
    assert t.edge_control_detail("op.other") == ("ALLOW", [])
    log_is_whole(t)
    ev.record(overrides_to_p1=5, p1=a["message"], flagged_records=len(flagged))
    ev.require_signoff("Security reviewed the flagged records and the P1 (TC-G-16)")


@pytest.mark.case("TC-G-16")
def test_a_configuration_push_needs_a_co_sign(svc, cards, ev):
    t = svc
    t.core_trust_update(cards.cert("ca"), cards.crl())
    assert t.edge_login(ENG, role="engineer") == "ALLOW"
    assert t.edge_login(OPR) == "ALLOW"

    # Both cards, the co-signer a supervisor: the push goes through, audited with both.
    assert push(t, cards) == ("ALLOW", [])
    ok = audits(t, "CONFIG_PUSH")[-1]
    assert ok["decision"] == "ALLOW" and ok["resource"].endswith(f"/config/{DIGEST}"), ok
    assert "co-signed by Test Supervisor 01" in ok["automated_response_taken"], ok
    assert p1s(t, "CONFIG_PUSH_NOT_COSIGNED") == []

    # Every push without a valid co-sign: refused, flagged and a P1.
    refused = {
        "one card only": t.edge_control_detail(ENG, "CONFIG_PUSH"),
        "no co-signer": push(t, cards, cosigner=None),
        "co-signer not a supervisor": push(t, cards, cosigner="operator"),
        "co-signer approved another configuration": push(t, cards, signed_digest="00" * 32),
        "co-signer card revoked": push(t, cards, cosigner="revoked"),
    }
    for case, (d, inds) in refused.items():
        assert d == "DENY", case
        assert inds[0] == "CONFIG_PUSH_NOT_COSIGNED" and "TWO_PERSON_CHECK_FAILED" in inds, (case, inds)
        assert inds[-1] == "P1_SECURITY_OPERATIONS", (case, inds)
    assert refused["no co-signer"][1][2] == "NO_COSIGN"
    assert refused["co-signer not a supervisor"][1][2] == "COSIGNER_NOT_SUPERVISOR"
    alerts = p1s(t, "CONFIG_PUSH_NOT_COSIGNED")
    assert len(alerts) == len(refused), alerts
    assert all(a["payload"]["principal"] == ENG for a in alerts)

    # Someone whose role holds no push at all: A-11's refusal, as before (not an insider push).
    assert push(t, cards, requester="operator", principal=OPR) == ("DENY", ["ROLE_NOT_PERMITTED"])
    assert len(p1s(t, "CONFIG_PUSH_NOT_COSIGNED")) == len(refused)
    log_is_whole(t)
    ev.record(refused=sorted(refused), p1=len(alerts))
    ev.require_signoff("Security reviewed the refused pushes, their P1s and the co-signed push")


def test_the_two_person_rule_while_isolated_still_holds(svc, cards):
    t = svc
    t.core_trust_update(cards.cert("ca"), cards.crl())
    assert t.edge_login(OPR) == "ALLOW"
    t.wait(1100)
    t.cut_backhaul()
    t.wait(300)
    assert t.edge_status == "ISOLATED"
    # No grant: no control, whatever the counts.
    for _ in range(6):
        assert t.edge_control_detail(OPR) == ("DENY", ["SESSION_READ_ONLY"])
    assert p1s(t, "BULK_TRACK_OVERRIDE") == [], "refused actions are not overrides"
    # A configuration push's co-sign is not a control grant (its request has its own type).
    c = t.cosign_challenge()
    msg = t.config_cosign_message(c, cards.cert("operator"), cards.cert("supervisor"), DIGEST)
    d, inds = t.grant_control(OPR, c, cards.cert("operator"), cards.sign("operator", msg),
                              cards.cert("supervisor"), cards.sign("supervisor", msg))
    assert d == "DENY" and "TWO_PERSON_CHECK_FAILED" in inds, inds
    assert t.edge_control_detail(OPR)[0] == "DENY"
    log_is_whole(t)


def test_thresholds_are_tuned_only_by_a_signed_configuration(tmp_path):
    key = mode_key()

    def start(body: bytes) -> ServicesTarget:
        path = tmp_path / "insider.json"
        path.write_bytes(body)
        return ServicesTarget(mode_signing_key=key, edge_env={"NAD_INSIDER_CONFIG": str(path)})

    # Signed with the node's configuration key, within bounds: in force, and recorded.
    try:
        t = start(sign_insider(key, EDGE_NODE_ID, 3, 120))
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    try:
        need(t)
        th = t.insider_thresholds()
        assert (th["track_overrides"], th["window_s"]) == (3, 120), th
        assert th["source"].startswith("signed by sec.lead"), th
        t.wait(50)                       # pulls the edge's events
        rec = audits(t, "INSIDER_THRESHOLDS")
        assert len(rec) == 1 and "3 track overrides" in rec[0]["automated_response_taken"], rec
        assert t.edge_login("op.insider") == "ALLOW"
        assert t.edge_control_detail("op.insider")[1] == []
        assert t.edge_control_detail("op.insider")[1] == []
        assert t.edge_control_detail("op.insider")[1] == ["BULK_TRACK_OVERRIDE", "P1_SECURITY_OPERATIONS"]
    finally:
        t.close()

    # Anything else stops the node: another key, another node, out of bounds, tampered.
    good = sign_insider(key, EDGE_NODE_ID, 3, 120)
    tampered = good.replace(b'\\"insider_track_overrides\\": 3', b'\\"insider_track_overrides\\": 20')
    assert tampered != good
    for case, body, code in (
        ("another key", sign_insider(mode_key(), EDGE_NODE_ID, 3, 120), "INSIDER_CONFIG_BAD_SIGNATURE"),
        ("another node", sign_insider(key, "EDGE-SOMEWHERE-ELSE", 3, 120), "INSIDER_CONFIG_OTHER_NODE"),
        ("threshold too high", sign_insider(key, EDGE_NODE_ID, 50, 600), "INSIDER_CONFIG_OUT_OF_RANGE"),
        ("window too short", sign_insider(key, EDGE_NODE_ID, 5, 10), "INSIDER_CONFIG_OUT_OF_RANGE"),
        ("tampered", tampered, "INSIDER_CONFIG_BAD_SIGNATURE"),
    ):
        with pytest.raises(ServiceError) as e:
            start(body).close()
        assert "refused to start" in str(e.value) and code in str(e.value), (case, str(e.value))
