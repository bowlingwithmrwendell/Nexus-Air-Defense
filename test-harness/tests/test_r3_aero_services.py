"""R-3 (#130): aerodrome data reaches the real edge, is checked there, and its status reaches the
console over mTLS.

Services target only. The bundles are synthetic and signed here with a throwaway P-256 key
standing in for the import key (the key-store signing and the two-person import are R-2,
tested in crates/aero-import). An expired cycle needs a clock the services cannot move, so the
"out of date" Caution itself is proven in crates/aero-import/tests/edge.rs; here the console
shows the "not loaded" Caution and clears it once a good bundle arrives.
"""
from __future__ import annotations

import datetime as dt
import json
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nexus_harness import schemas
from nexus_harness.pki import make_test_pki
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

from test_c2_console_services import connect, picture


def day(offset: int) -> str:
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=offset)).isoformat()


def bundle(start: int) -> bytes:
    return json.dumps({
        "schema_version": "1.0.0",
        "cycle_effective": day(start),
        "cycle_expires": day(start + 28),
        "source": {"publication": "FAA NASR 28-day subscription", "file": "APT_BASE.csv",
                   "sha256": "799c7bcc" * 8, "licence": "Public domain (FAA digital products)"},
        "record_count": 2,
        "records": [{"lid": "DAL"}, {"lid": "DFW"}],
    }).encode()


def seal(key: ec.EllipticCurvePrivateKey, body: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(body, ec.ECDSA(hashes.SHA256())))
    return f"nadaero1.{body.hex()}.{(r.to_bytes(32, 'big') + s.to_bytes(32, 'big')).hex()}".encode()


def aero_soon(conn, check, within_s: float = 1.0):
    """The console's aero status once `check` holds (the edge sends a new picture every 50 ms)."""
    import time
    deadline = time.monotonic() + within_s
    while True:
        a = picture(conn)["aero"]
        if check(a) or time.monotonic() > deadline:
            return a
        time.sleep(0.02)


@pytest.fixture
def edge(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"R-3 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"R-3 needs the services, the test PKI tool and the built console: {exc}")
    if "aero_reference" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without aerodrome data")
    key = ec.generate_private_key(ec.SECP256R1())
    try:
        yield t, pki, key
    finally:
        t.close()


def test_a_good_bundle_reaches_the_console_and_bad_ones_change_nothing(edge):
    t, pki, key = edge
    conn = connect(t, pki)
    assert picture(conn)["aero"] is None, "no import key yet: nothing claimed"

    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    a = aero_soon(conn, lambda a: a is not None)
    assert a["caution"] == "Aeronautical data not loaded"

    good = seal(key, bundle(0))
    assert t.aero_push(good) == {"applied": True, "cycle": day(0)}
    a = aero_soon(conn, lambda a: a and a["cycle_effective"])
    assert a == {"cycle_effective": day(0), "cycle_expires": day(28), "expired": False,
                 "caution": None}

    tampered = bytearray(good)
    tampered[40] ^= 0x01
    foreign = seal(ec.generate_private_key(ec.SECP256R1()), bundle(1))
    cases = {
        "AERO_BUNDLE_SIGNATURE_INVALID": bytes(tampered),
        "AERO_BUNDLE_UNSIGNED": good.rsplit(b".", 1)[0] + b".",
        "AERO_BUNDLE_ROLLBACK": good,
        "AERO_BUNDLE_WRONGLY_DATED": seal(key, bundle(40)),
    }
    for want, wire in cases.items():
        r = t.aero_push(wire)
        assert r == {"applied": False, "refusal": want}, (want, r)
    assert t.aero_push(foreign)["refusal"] == "AERO_BUNDLE_SIGNATURE_INVALID"
    assert picture(conn)["aero"]["cycle_effective"] == day(0), "last good copy kept"

    # Every decision is in the edge's hash-chained security log, schema-valid.
    t.wait(10)  # pulls the edge's events into the log
    aero = [e.data["payload"] for e in t.log.select("audit")
            if e.data["payload"]["action"] == "AERO_DATA_RECEIVED"]
    assert [r["decision"] for r in aero] == ["ALLOW"] + ["DENY"] * 5
    for r in aero:
        assert schemas.errors("security.audit.v1", r) == []
    log = t.security_log()
    assert log["verified"] and log["records"] == len(t.log.select("audit")), log


def test_the_copy_keeps_working_when_the_edge_is_isolated(edge):
    t, pki, key = edge
    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    assert t.aero_push(seal(key, bundle(-3)))["applied"]
    t.cut_backhaul()
    conn = connect(t, pki)
    import time
    deadline = time.monotonic() + 1.0
    while (p := picture(conn))["link"] != "ISOLATED":
        assert time.monotonic() < deadline
        time.sleep(0.02)
    assert p["aero"]["cycle_effective"] == day(-3) and p["aero"]["caution"] is None
    assert t.aero_status()["cycle_effective"] == day(-3)
