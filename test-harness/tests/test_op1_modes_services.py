"""OP-1 (#294): operational and training modes, never mixed (blueprint Section 1, Operating Modes).

Services target only: the real edge and core, each started with a signed mode configuration
made for this run (a throwaway P-256 mode key). Synthetic traffic only (G-2 R-3): "live" reports
are the seeded scenario with the SIM flag cleared, standing in for a live feed.

Product Owner, 2026-11-29: training nodes never connect to an operational core. Each mode has
its own track-link keys, so a node of the other mode can never be trusted or opened.
"""
from __future__ import annotations

import json
import os

import pytest

from nexus_harness import schemas
from nexus_harness.services import (CORE_NODE_ID, EDGE_NODE_ID, ServiceError, ServicesTarget,
                                    mode_key, sign_mode)
from nexus_harness.target import Unsupported

SEED, COUNT = 21, 6


def start(**kw) -> ServicesTarget:
    try:
        t = ServicesTarget(**kw)
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "node_mode" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without OP-1")
    return t


def edge_call(t, op, **args):
    return t.services["nexus-edge"].call(op, **args)


def feed(t, scans, live=False):
    t._fed = True                                    # traffic is fed through the channel below
    for k in scans:
        r = edge_call(t, "ingest_scenario", seed=SEED, count=COUNT, t_s=float(k), live=live)
        assert r["refused_blocks"] == 0, r


# ---- fail closed: no valid signed configuration, no node --------------------------------------

def tampered(body: bytes) -> bytes:
    v = json.loads(body)
    v["config"] = v["config"].replace("TRAINING", "OPERATIONAL")
    return json.dumps(v).encode()


def unsigned(body: bytes) -> bytes:
    v = json.loads(body)
    del v["signature"]
    return json.dumps(v).encode()


@pytest.mark.parametrize("case,code", [
    ("missing", "MODE_CONFIG_MISSING"),
    ("unsigned", "MODE_CONFIG_BAD_SIGNATURE"),
    ("tampered", "MODE_CONFIG_BAD_SIGNATURE"),
    ("other_key", "MODE_CONFIG_BAD_SIGNATURE"),
    ("other_node", "MODE_CONFIG_OTHER_NODE"),
    ("unknown_mode", "MODE_UNKNOWN"),
])
@pytest.mark.parametrize("service", ["nexus-edge", "nexus-core"])
def test_a_node_without_a_valid_signed_mode_does_not_start(service, case, code):
    key = mode_key()
    node = EDGE_NODE_ID if service == "nexus-edge" else CORE_NODE_ID
    good = sign_mode(key, node, "TRAINING")
    body = {
        "missing": None,
        "unsigned": unsigned(good),
        "tampered": tampered(good),
        "other_key": sign_mode(mode_key(), node, "TRAINING"),
        "other_node": sign_mode(key, "EDGE-SOMEWHERE-ELSE", "TRAINING"),
        "unknown_mode": sign_mode(key, node, "MIXED"),
    }[case]
    with pytest.raises(ServiceError) as e:
        ServicesTarget(mode_files={service: body}, mode_signing_key=key).close()
    assert code in str(e.value), str(e.value)
    assert "refused to start" in str(e.value)


def test_the_same_files_signed_properly_start():
    key = mode_key()
    t = ServicesTarget(mode_files={"nexus-edge": sign_mode(key, EDGE_NODE_ID, "TRAINING")},
                       mode_signing_key=key)
    t.close()


# ---- the mode is recorded, with who set it ------------------------------------------------

def test_the_mode_and_who_set_it_are_audited():
    t = start(mode="OPERATIONAL")
    try:
        t.wait(50)
        audits = [e.data["payload"] for e in t.log.select("audit")
                  if e.data["payload"]["action"] == "NODE_MODE"]
        assert len(audits) == 1
        a = audits[0]
        assert schemas.errors("security.audit.v1", a) == []
        assert a["decision"] == "ALLOW" and a["actor"]["principal_id"] == "harness.operator"
        assert "OPERATIONAL" in a["automated_response_taken"]
        assert edge_call(t, "edge_mode")["mode"] == "OPERATIONAL"
        assert t.services["nexus-core"].call("core_mode")["mode"] == "OPERATIONAL"
    finally:
        t.close()


# ---- operational refuses simulated reports; training marks everything ------------------------

def test_operational_refuses_simulated_reports_and_tracks_live_ones():
    t = start(mode="OPERATIONAL")
    try:
        feed(t, range(4))                            # simulated: the SIM flag is set
        m = edge_call(t, "edge_mode")
        assert m["measurements"] == 0, "no simulated report reached a track"
        assert t.track_info()["count"] == 0
        assert set(m["simulated_refused"]) == {"0/1", "0/2"}, "counted per sensor"
        assert sum(m["simulated_refused"].values()) >= 4 * COUNT
        t.wait(200)
        cautions = [e for e in t.log.select("alert")
                    if "refused in OPERATIONAL mode" in e.data["message"]]
        assert [c.data["level"] for c in cautions] == ["CAUTION", "CAUTION"], \
            "one Caution per sensor, not one per report"
        feed(t, range(4, 8), live=True)              # the same traffic, SIM flag cleared
        assert t.track_info()["count"] == COUNT, "live reports are tracked"
    finally:
        t.close()


def test_training_tracks_simulated_reports_and_says_training():
    t = start(mode="TRAINING")
    try:
        feed(t, range(3))
        assert t.track_info()["count"] == COUNT
        assert edge_call(t, "edge_mode")["simulated_refused"] == {}
        assert edge_call(t, "edge_mode")["mode"] == "TRAINING"
    finally:
        t.close()


# ---- never connect: a node of the other mode cannot be trusted or opened ----------------------

KEYSTORE = ("NAD_PKCS11_MODULE", "NAD_TOKEN_LABEL", "SOFTHSM2_CONF", "SOFTHSM_USER_PIN")


@pytest.mark.parametrize("edge_mode,core_mode", [("TRAINING", "OPERATIONAL"),
                                                 ("OPERATIONAL", "TRAINING")])
def test_a_node_of_the_other_mode_is_never_trusted_or_opened(edge_mode, core_mode):
    if any(not os.environ.get(k) for k in KEYSTORE):
        pytest.skip("key store not configured for this run")
    t = start(mode=edge_mode, core_mode=core_mode, keystore=True)
    try:
        key_id = f"op1{os.getpid()}{edge_mode[0]}"
        # The edge makes keys in its own mode; the core looks only in its own mode's labels.
        edge = edge_call(t, "link_keys", key_id=key_id, generate=True)
        core = t.services["nexus-core"]
        other = "nad-train-link-" if edge_mode == "TRAINING" else "nad-link-"
        mine = "nad-link-" if core_mode == "OPERATIONAL" else "nad-train-link-"
        with pytest.raises(ServiceError, match=f"no key labelled \"{mine}"):
            core.call("trust_edge", **edge)
        assert other != mine
        feed(t, range(3), live=edge_mode == "OPERATIONAL")
        tid = sorted(int(i) for i in t.track_ids())[0]
        sealed = t.seal_track(tid)
        r = core.call("receive_track", envelope=sealed["envelope"])
        assert r["accepted"] is False and r["refusal"] in ("UNKNOWN_EDGE", "UNKNOWN_KEY")
        assert schemas.errors("security.audit.v1", r["audit"]) == []
        assert r["audit"]["decision"] == "DENY"
    finally:
        t.close()


def test_the_same_mode_connects():
    if any(not os.environ.get(k) for k in KEYSTORE):
        pytest.skip("key store not configured for this run")
    t = start(mode="TRAINING", keystore=True)
    try:
        key_id = f"op1{os.getpid()}same"
        t.link_keys(key_id=key_id, generate=True)
        feed(t, range(3))
        tid = sorted(int(i) for i in t.track_ids())[0]
        r = t.core_receive(t.seal_track(tid)["envelope"])
        assert r["accepted"] is True, r
    finally:
        t.close()


def test_the_console_is_told_the_mode(tmp_path):
    import http.client
    import ssl
    import time

    from nexus_harness.pki import make_test_pki

    try:
        pki = make_test_pki(tmp_path / "pki")
    except Unsupported as exc:
        pytest.skip(f"needs the test PKI tool: {exc}")
    for mode in ("TRAINING", "OPERATIONAL"):
        t = start(mode=mode, edge_env=ServicesTarget.console_env(pki))
        try:
            ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
            ctx.load_cert_chain(str(pki.cert("operator")), str(pki.key("operator")))
            deadline = time.monotonic() + 2.0
            while True:
                c = http.client.HTTPSConnection("localhost", t.console_port(), context=ctx, timeout=5)
                c.request("GET", "/tracks")
                r = c.getresponse()
                body = r.read()
                c.close()
                if r.status == 200 and json.loads(body).get("mode"):
                    break
                assert time.monotonic() < deadline, (r.status, body[:200])
                time.sleep(0.05)
            assert json.loads(body)["mode"] == mode
        finally:
            t.close()
