"""A-5c (#168): TC-G-01 through the real edge service, not only in code.

The harness plays two outside parties and nothing else:
  * the core: it sends the edge its CA root and revocation lists;
  * the console's card readers: they sign with the throwaway test cards (E-1).
Every check is the edge service's own (A-5a, A-5b, A-7a). The test CA lives only in this
run's temporary directory and in harness builds; production builds never contain it (CI guard).

Grant expiry after 15 minutes cannot run in real time here; it is proven at code level
(`crates/edge-access/tests/grant_lifecycle.rs`) and on staging.
"""
from __future__ import annotations

import pytest

from nexus_harness.pki import make_test_pki
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

OP = "Test Operator 01"          # the operator card's name; the session must belong to it
DER = serialization.Encoding.DER


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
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


def isolate_with_operator(svc, cards) -> None:
    """The core sends its trust; the operator signs in on site; then the link is cut."""
    svc.core_trust_update(cards.cert("ca"), cards.crl())
    assert svc.edge_login(OP) == "ALLOW"
    svc.wait(1100)   # lists carry whole seconds: the list held at the cut is clearly older
    svc.cut_backhaul()
    svc.wait(300)
    assert svc.edge_status == "ISOLATED"


def attempt(svc, cards, *, op="operator", sup="supervisor", op_signs=True, sup_signs=True,
            sup_sig=None, sup_on_site=True, challenge=None):
    """One co-sign attempt. Both cards sign the edge's request unless told otherwise."""
    c = challenge or svc.cosign_challenge()
    sup_cert = cards.cert(sup) if sup else None
    msg = svc.cosign_message(c, cards.cert(op), sup_cert or b"")
    return svc.grant_control(
        OP, c, cards.cert(op),
        cards.sign(op, msg) if op_signs else None,
        sup_cert,
        sup_sig if sup_sig is not None else (cards.sign(sup, msg) if sup and sup_signs else None),
        supervisor_on_site=sup_on_site,
    )


def test_two_person_cosign_through_the_edge_service(svc, cards):
    isolate_with_operator(svc, cards)
    assert svc.edge_control(OP) == "DENY", "control while isolated without a co-sign"

    # Second card from an earlier request: the supervisor's signature does not cover this one.
    c_old = svc.cosign_challenge()
    old_sig = cards.sign("supervisor", svc.cosign_message(c_old, cards.cert("operator"), cards.cert("supervisor")))

    refused = {
        "no co-signer": attempt(svc, cards, sup=None),
        "no operator card": attempt(svc, cards, op_signs=False),
        "co-signer not a supervisor": attempt(svc, cards, sup="operator"),
        "co-signer card from another CA": attempt(svc, cards, sup="wrong_issuer"),
        "operator card revoked": attempt(svc, cards, op="revoked"),
        "co-signer not on site": attempt(svc, cards, sup_on_site=False),
        "replayed supervisor signature": attempt(svc, cards, sup_sig=old_sig),
    }
    for case, (decision, indicators) in refused.items():
        assert decision == "DENY", case
        assert "TWO_PERSON_CHECK_FAILED" in indicators, (case, indicators)
    assert refused["no co-signer"][1][-1] == "NO_COSIGN"
    assert refused["no operator card"][1][-1] == "NO_OPERATOR_CARD"
    assert refused["co-signer not a supervisor"][1][-1] == "COSIGNER_NOT_SUPERVISOR"
    assert refused["co-signer not on site"][1][-1] == "COSIGNER_NOT_ON_SITE"
    assert refused["replayed supervisor signature"][1][-1] == "COSIGNER_CARD_PROOF_INVALID"
    assert svc.edge_control(OP) == "DENY", "a refused co-sign left control behind"

    # Both cards, both on site: control for at most 15 minutes.
    c = svc.cosign_challenge()
    assert attempt(svc, cards, challenge=c) == ("ALLOW", [])
    assert svc.edge_control(OP) == "ALLOW"
    # The same challenge again: single use.
    decision, indicators = attempt(svc, cards, challenge=c)
    assert decision == "DENY" and "TWO_PERSON_CHECK_FAILED" in indicators

    # Every attempt is audited, with both people named, and in the tamper-proof log.
    grants = [e.data["payload"] for e in svc.log.select("audit")
              if e.data["payload"]["action"] == "CONTROL_GRANT"]
    assert len(grants) == len(refused) + 2, [g["automated_response_taken"] for g in grants]
    assert [g["decision"] for g in grants].count("ALLOW") == 1
    assert "co-signed by Test Supervisor 01" in next(g for g in grants if g["decision"] == "ALLOW")["automated_response_taken"]
    log = svc.security_log()
    audits = len(svc.log.select("audit"))
    assert log["verified"] and log["records"] == audits and log["write_failures"] == 0, (log, audits)


def test_reconnect_applies_a_list_signed_after_the_cut_first(svc, cards):
    isolate_with_operator(svc, cards)
    assert attempt(svc, cards) == ("ALLOW", [])
    assert svc.edge_control(OP) == "ALLOW"          # an action taken while isolated
    assert svc.core_revoke(OP) is False, "a cut-off edge heard the core"

    svc.core_hold_revocations(True)                 # the core is slow to send its list
    svc.restore_backhaul()
    svc.wait(400)
    assert svc.edge_status == "HEALTHY"
    assert not svc.may_replay(), "telemetry replay allowed before any list arrived"
    assert svc.edge_login("op.remote", local=False) == "DENY"

    stale = svc.core_push_revocations(signed_before_cut=True)
    assert not stale["accepted"], stale
    assert not svc.may_replay(), "a list from before the cut unlocked replay"

    fresh = svc.core_push_revocations()
    assert fresh["accepted"] and fresh["synced"], fresh
    assert fresh["ended"] == [OP] and fresh["flagged"] >= 1, fresh
    p1 = svc.log.first("alert", where=lambda e: e.data.get("priority") == "P1")
    assert p1 is not None and "Security Operations" in p1.data["audience"]
    assert svc.may_replay()
    assert svc.edge_session_mode(OP) is None
    assert svc.edge_login("op.remote", local=False) == "ALLOW"
    flagged = [e for e in svc.log.select("audit")
               if "REVOKED_WHILE_ISOLATED" in e.data["payload"]["threat_indicators"]]
    assert flagged, "the isolated action by the revoked operator was not flagged"
    # A-7b: the P1 itself is in the audit trail, so it lands in the tamper-proof log.
    assert any(e.data["payload"]["action"] == "P1_ALERT" for e in svc.log.select("audit"))
    log = svc.security_log()
    assert log["verified"] and log["records"] == len(svc.log.select("audit")), log
