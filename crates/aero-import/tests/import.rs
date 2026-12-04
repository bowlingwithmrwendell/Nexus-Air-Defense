//! R-2 (#129) acceptance tests: two people, signed bundles, every refusal audited.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | Signed with the import key in the key store; FAA SHA-256 recorded | `the_real_nasr_bundle_signed_in_the_key_store_imports`, `a_good_import_is_held_and_audited` |
//! | Refuses unsigned, altered, older-cycle or wrongly dated; each refusal logged | `every_bad_bundle_is_refused_and_audited`, `a_rollback_or_replay_is_refused`, `wrong_dates_are_refused` |
//! | Data officer plus supervisor co-sign; one person alone refused | `one_person_alone_is_refused`, `the_two_people_must_be_who_they_say` |
//! | Reuses the A-6 signed-list pattern and its refusal tests | the A-6 cases (malformed, unsigned, bad signature, tampered, rollback) run here against `open_wire` |

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_aero_import::*;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const CORE: &str = "core-01";

struct TestKey(SigningKey);
impl BundleSigner for TestKey {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

fn import_key() -> TestKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    TestKey(SigningKey::from_slice(&b).unwrap())
}

fn public(k: &TestKey) -> Vec<u8> {
    k.0.verifying_key().to_sec1_bytes().to_vec()
}

fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

fn day(offset: i64) -> String {
    let days = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400) as i64
        + offset;
    let d = time::Date::from_julian_day(days as i32 + 2_440_588).unwrap();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// A small `aero.reference.v1` bundle effective `from` days from today (synthetic: test data).
fn bundle(from: i64) -> Value {
    json!({
        "schema_version": "1.0.0",
        "cycle_effective": day(from),
        "cycle_expires": day(from + 28),
        "source": {"publication": "FAA NASR 28-day subscription", "file": "APT_BASE.csv",
                   "sha256": "799c7bcc".repeat(8), "licence": "Public domain (FAA digital products)"},
        "record_count": 3,
        "records": [{"lid": "ADS"}, {"lid": "DAL"}, {"lid": "DFW"}],
    })
}

struct Desk {
    pki: TestPki,
    officer: TestCert,
    key: TestKey,
    imp: Importer,
}

fn desk() -> Desk {
    let pki = TestPki::generate().unwrap();
    let officer = pki
        .issue_card("officer", OFFICER_ROLE, "Test Data Officer 01")
        .unwrap();
    let key = import_key();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let imp = Importer::new(CORE, &public(&key), trust).unwrap();
    Desk {
        pki,
        officer,
        key,
        imp,
    }
}

/// Runs one import: `officer` and `cosigner` (None = nobody) sign the request for `wire`.
fn run(d: &mut Desk, wire: &[u8], officer: &TestCert, cosigner: Option<&TestCert>) -> Imported {
    let now = SystemTime::now();
    let challenge = d.imp.challenge(now);
    let sup_cert = cosigner.map(|c| c.cert_der.as_slice());
    let msg = request_bytes(
        CORE,
        &challenge,
        wire,
        &officer.cert_der,
        sup_cert.unwrap_or_default(),
    );
    let officer_sig = card_sign(officer, &msg);
    let sup_sig = cosigner.map(|c| card_sign(c, &msg));
    d.imp.import(
        &ImportRequest {
            wire,
            challenge,
            officer_cert: &officer.cert_der,
            officer_sig: Some(&officer_sig),
            supervisor_cert: sup_cert,
            supervisor_sig: sup_sig.as_deref(),
        },
        now,
    )
}

fn good(d: &mut Desk, from: i64) -> Vec<u8> {
    seal(&d.key, &serde_json::to_vec(&bundle(from)).unwrap()).unwrap()
}

fn assert_audit(events: &[Value], decision: &str, indicator: Option<&str>) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    for f in schema["required"].as_array().unwrap() {
        assert!(
            e.get(f.as_str().unwrap()).is_some(),
            "audit missing {f}: {e}"
        );
    }
    assert_eq!(e["action"], "AERO_DATA_IMPORT");
    assert_eq!(e["decision"], decision, "{e}");
    match indicator {
        Some(i) => assert_eq!(e["threat_indicators"], json!([i]), "{e}"),
        None => assert_eq!(e["threat_indicators"], json!([])),
    }
}

#[test]
fn a_good_import_is_held_and_audited() {
    let mut d = desk();
    let wire = good(&mut d, 0);
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    let r = run(&mut d, &wire, &officer, Some(&sup));
    let held = r.result.clone().expect("two people, signed, current cycle");
    assert_eq!(held.cycle_effective, day(0));
    assert_eq!(held.record_count, 3);
    assert_eq!(held.faa_sha256, "799c7bcc".repeat(8));
    assert_eq!(held.bundle_sha256, bundle_digest(&wire));
    assert_eq!(held.imported_by, "Test Data Officer 01");
    assert_eq!(held.wire, wire);
    assert_audit(&r.audit, "ALLOW", None);
    let resp = r.audit[0]["automated_response_taken"].as_str().unwrap();
    assert!(
        resp.contains(&format!("faa_sha256={}", "799c7bcc".repeat(8))),
        "{resp}"
    );
    assert!(resp.contains("co-signed by"), "{resp}");
    assert_eq!(d.imp.held().unwrap().cycle_effective, day(0));
}

#[test]
fn one_person_alone_is_refused() {
    let mut d = desk();
    let wire = good(&mut d, 0);
    let officer = d.officer.clone();
    let r = run(&mut d, &wire, &officer, None);
    assert_eq!(r.result.unwrap_err(), ImportRefusal::NoCosign);
    assert_audit(&r.audit, "DENY", Some("NO_COSIGN"));
    // The same officer's card twice is still one person.
    let r = run(&mut d, &wire, &officer, Some(&officer));
    assert_eq!(r.result.unwrap_err(), ImportRefusal::CosignerNotSupervisor);
    assert!(d.imp.held().is_none(), "nothing imported");
}

#[test]
fn the_two_people_must_be_who_they_say() {
    let mut d = desk();
    let wire = good(&mut d, 0);
    let p = d.pki.clone_cards();
    let officer = d.officer.clone();
    // An operator is not a data officer; a second data officer is not a supervisor.
    let second_officer = d
        .pki
        .issue_card("officer2", OFFICER_ROLE, "Test Data Officer 02")
        .unwrap();
    let same_name_sup = d
        .pki
        .issue_card("dualrole", SUPERVISOR_ROLE, "Test Data Officer 01")
        .unwrap();
    for (who, sup, want) in [
        (&p.operator, &p.supervisor, "IMPORTER_NOT_DATA_OFFICER"),
        (&officer, &second_officer, "COSIGNER_NOT_SUPERVISOR"),
        (&officer, &p.operator, "COSIGNER_NOT_SUPERVISOR"),
        (&officer, &same_name_sup, "SAME_PERSON"),
        (&officer, &p.expired, "CARD_CERT_EXPIRED"),
        (&officer, &p.revoked, "CARD_CERT_REVOKED"),
        (&officer, &p.wrong_issuer, "CARD_CERT_WRONG_ISSUER"),
    ] {
        let r = run(&mut d, &wire, who, Some(sup));
        let got = r.result.unwrap_err();
        assert_eq!(got.indicator(), want, "{} + {}", who.name, sup.name);
        assert_audit(&r.audit, "DENY", Some(want));
    }
    assert!(d.imp.held().is_none());
}

#[test]
fn the_cards_must_approve_this_bundle_and_challenge() {
    let mut d = desk();
    let wire = good(&mut d, 0);
    let other = good(&mut d, 1);
    let now = SystemTime::now();
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    let attempt = |imp: &mut Importer, signed_for: &[u8], sent: &[u8], forge_sup: bool| {
        let c = imp.challenge(now);
        let msg = request_bytes(CORE, &c, signed_for, &officer.cert_der, &sup.cert_der);
        let o = card_sign(&officer, &msg);
        let s = if forge_sup {
            card_sign(&officer, &msg)
        } else {
            card_sign(&sup, &msg)
        };
        imp.import(
            &ImportRequest {
                wire: sent,
                challenge: c,
                officer_cert: &officer.cert_der,
                officer_sig: Some(&o),
                supervisor_cert: Some(&sup.cert_der),
                supervisor_sig: Some(&s),
            },
            now,
        )
        .result
    };
    // Approved one bundle, then swapped for another: both card proofs fail.
    assert_eq!(
        attempt(&mut d.imp, &wire, &other, false).unwrap_err(),
        ImportRefusal::OfficerProofInvalid
    );
    // The officer signs for the supervisor.
    assert_eq!(
        attempt(&mut d.imp, &wire, &wire, true).unwrap_err(),
        ImportRefusal::CosignerProofInvalid
    );
    // A challenge the core never issued, or one already used.
    let msg = request_bytes(CORE, &[7; 32], &wire, &officer.cert_der, &sup.cert_der);
    let req = ImportRequest {
        wire: &wire,
        challenge: [7; 32],
        officer_cert: &officer.cert_der,
        officer_sig: Some(&card_sign(&officer, &msg)),
        supervisor_cert: Some(&sup.cert_der),
        supervisor_sig: Some(&card_sign(&sup, &msg)),
    };
    assert_eq!(
        d.imp.import(&req, now).result.unwrap_err(),
        ImportRefusal::ChallengeUnknownOrReplayed
    );
    // A challenge answered too late.
    let c = d.imp.challenge(now);
    let msg = request_bytes(CORE, &c, &wire, &officer.cert_der, &sup.cert_der);
    let late = ImportRequest {
        challenge: c,
        officer_sig: Some(&card_sign(&officer, &msg)),
        supervisor_sig: Some(&card_sign(&sup, &msg)),
        ..req.clone()
    };
    let r = d
        .imp
        .import(&late, now + CHALLENGE_MAX_AGE + Duration::from_secs(1));
    assert_eq!(r.result.unwrap_err(), ImportRefusal::ChallengeStale);
    assert_eq!(
        d.imp.import(&late, now).result.unwrap_err(),
        ImportRefusal::ChallengeUnknownOrReplayed,
        "single use"
    );
    assert!(d.imp.held().is_none());
}

#[test]
fn every_bad_bundle_is_refused_and_audited() {
    // The A-6 list refusal cases, run against the same wire check (open_wire), plus contents.
    let mut d = desk();
    let body = serde_json::to_vec(&bundle(0)).unwrap();
    let wire = seal(&d.key, &body).unwrap();
    let text = String::from_utf8(wire.clone()).unwrap();
    let (prefix_body, _sig) = text.rsplit_once('.').unwrap();
    let stranger = import_key();
    let mut tampered = text.clone().into_bytes();
    tampered[20] = if tampered[20] == b'0' { b'1' } else { b'0' };
    let mut bad_content = Vec::new();
    for change in [
        json!({"record_count": 4}),
        json!({"schema_version": "2.0.0"}),
        json!({"records": [{"lid": "DFW"}, {"lid": "DAL"}, {"lid": "ADS"}]}),
        json!({"records": [{"lid": "DFW"}, {"lid": "DFW"}, {"lid": "DFX"}]}),
        json!({"source": {"publication": "Somebody's list", "file": "x", "sha256": "0", "licence": "x"}}),
        json!({"cycle_effective": "2026-13-01"}),
    ] {
        let mut b = bundle(0);
        for (k, v) in change.as_object().unwrap() {
            b[k] = v.clone();
        }
        bad_content.push(seal(&d.key, &serde_json::to_vec(&b).unwrap()).unwrap());
    }
    let mut missing = bundle(0);
    missing.as_object_mut().unwrap().remove("source");
    bad_content.push(seal(&d.key, &serde_json::to_vec(&missing).unwrap()).unwrap());

    let mut cases: Vec<(Vec<u8>, &str)> = vec![
        (b"garbage".to_vec(), "AERO_BUNDLE_MALFORMED"),
        (
            format!("nadrl1.{}", &prefix_body[9..]).into_bytes(),
            "AERO_BUNDLE_MALFORMED",
        ),
        (
            format!("{prefix_body}.").into_bytes(),
            "AERO_BUNDLE_UNSIGNED",
        ),
        (prefix_body.as_bytes().to_vec(), "AERO_BUNDLE_UNSIGNED"),
        (
            seal(&stranger, &body).unwrap(),
            "AERO_BUNDLE_SIGNATURE_INVALID",
        ),
        (tampered, "AERO_BUNDLE_SIGNATURE_INVALID"),
    ];
    for w in bad_content {
        cases.push((w, "AERO_BUNDLE_CONTENT_INVALID"));
    }
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    for (w, want) in cases {
        let r = run(&mut d, &w, &officer, Some(&sup));
        assert_eq!(
            r.result.unwrap_err().indicator(),
            want,
            "{}",
            String::from_utf8_lossy(&w[..w.len().min(40)])
        );
        assert_audit(&r.audit, "DENY", Some(want));
        assert!(r.audit[0]["automated_response_taken"]
            .as_str()
            .unwrap()
            .starts_with("IMPORT_REFUSED bundle_sha256="));
    }
    assert!(d.imp.held().is_none(), "nothing refused was held");
}

#[test]
fn a_rollback_or_replay_is_refused() {
    let mut d = desk();
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    let older = good(&mut d, -2);
    let current = good(&mut d, 0);
    assert!(run(&mut d, &current, &officer, Some(&sup)).result.is_ok());
    for (w, why) in [(&current, "replay"), (&older, "older cycle")] {
        let r = run(&mut d, w, &officer, Some(&sup));
        assert_eq!(
            r.result.unwrap_err(),
            ImportRefusal::BundleRollback,
            "{why}"
        );
        assert_audit(&r.audit, "DENY", Some("AERO_BUNDLE_ROLLBACK"));
    }
    assert_eq!(
        d.imp.held().unwrap().cycle_effective,
        day(0),
        "still the current cycle"
    );
    let next = good(&mut d, 28);
    assert!(
        run(&mut d, &next, &officer, Some(&sup)).result.is_ok(),
        "next cycle, posted early"
    );
}

#[test]
fn wrong_dates_are_refused() {
    let mut d = desk();
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    let mut cases = vec![];
    // Expired: the cycle ended yesterday.
    cases.push(bundle(-29));
    // Too early: further ahead than the FAA posts a cycle.
    cases.push(bundle(29));
    // Expiry not 28 days after the effective date.
    let mut b = bundle(0);
    b["cycle_expires"] = json!(day(35));
    cases.push(b);
    let mut b = bundle(0);
    b["cycle_expires"] = json!(day(0));
    cases.push(b);
    for b in cases {
        let w = seal(&d.key, &serde_json::to_vec(&b).unwrap()).unwrap();
        let r = run(&mut d, &w, &officer, Some(&sup));
        assert_eq!(
            r.result.unwrap_err(),
            ImportRefusal::BundleWronglyDated,
            "{} → {}",
            b["cycle_effective"],
            b["cycle_expires"]
        );
        assert_audit(&r.audit, "DENY", Some("AERO_BUNDLE_WRONGLY_DATED"));
    }
    // The last day of a cycle still imports; the boundaries are exact.
    let w = good(&mut d, -27);
    assert!(run(&mut d, &w, &officer, Some(&sup)).result.is_ok());
}

#[test]
fn a_data_officer_card_still_cannot_sign_in() {
    // R-2 adds a role for the import desk only; it never signs in. A-11 adds `engineer` to the
    // sign-in roles (configuration only, nexus_security::authz); `data-officer` is still not one.
    let d = desk();
    let trust = TrustStore::new(&d.pki.ca.cert_der, &d.pki.crl_der).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(
        trust.check_card(&d.officer.cert_der, now).unwrap_err(),
        nexus_signin::Refusal::CertNoRole
    );
    assert!(trust.check_card(&d.pki.operator.cert_der, now).is_ok());
    assert_eq!(
        nexus_signin::SIGN_IN_ROLES,
        ["operator", "supervisor", "engineer"]
    );
}

/// Tests that use the key store take turns: one PKCS#11 token, one session at a time (as in
/// keystore/tests/softhsm.rs).
static TOKEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn the_real_nasr_bundle_signed_in_the_key_store_imports() {
    let _token = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    let (cfg, pin) = match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(c), Ok(p)) => (c, p),
        _ if std::env::var_os("CI").is_some() => panic!("CI must run R-2 against the key store"),
        _ => {
            eprintln!("skipping: key store not configured");
            return;
        }
    };
    // The R-1 fixture (FAA NASR, public domain), re-dated to the current cycle for the test.
    // No gzip library in the tree; the system tool unpacks the fixture.
    let out = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-harness/data/nasr/2026-10-01/APT_BASE.csv.gz"
        ))
        .output()
        .expect("gzip");
    assert!(out.status.success());
    let reading = nexus_aero_reference::read_apt_base(&out.stdout).unwrap();
    let faa_sha = reading.sha256.clone();
    let mut b: Value = serde_json::from_str(&reading.into_bundle().unwrap().to_json()).unwrap();
    b["cycle_effective"] = json!(day(-1));
    b["cycle_expires"] = json!(day(27));
    let body = serde_json::to_vec(&b).unwrap();

    let store = KeyStore::open(&cfg, &pin, "aero-import-test", &mut |e| panic!("{e}")).unwrap();
    let label = format!(
        "nad-aero-import-test-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let key = store.generate_signing_key(&label).unwrap();
    let wire = seal(
        &KeyStoreBundleSigner {
            store: &store,
            key: &key,
        },
        &body,
    )
    .unwrap();

    let pki = TestPki::generate().unwrap();
    let officer = pki
        .issue_card("officer", OFFICER_ROLE, "Test Data Officer 01")
        .unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let imp = Importer::new(CORE, &store.public_key(&key).unwrap(), trust).unwrap();
    let mut d = Desk {
        pki,
        officer: officer.clone(),
        key: import_key(),
        imp,
    };
    let sup = d.pki.supervisor.clone();
    let r = run(&mut d, &wire, &officer, Some(&sup));
    let held = r.result.expect("key-store-signed real bundle imports");
    assert_eq!(held.record_count, 19_427);
    assert_eq!(
        held.faa_sha256, faa_sha,
        "the FAA download's SHA-256 is recorded"
    );
    store.destroy(key).unwrap();
}

/// Copies of the standard test cards (TestPki is not Clone).
trait CloneCards {
    fn clone_cards(&self) -> Cards;
}
struct Cards {
    operator: TestCert,
    supervisor: TestCert,
    expired: TestCert,
    revoked: TestCert,
    wrong_issuer: TestCert,
}
impl CloneCards for TestPki {
    fn clone_cards(&self) -> Cards {
        Cards {
            operator: self.operator.clone(),
            supervisor: self.supervisor.clone(),
            expired: self.expired.clone(),
            revoked: self.revoked.clone(),
            wrong_issuer: self.wrong_issuer.clone(),
        }
    }
}

#[test]
fn every_import_key_loads_in_both_forms() {
    // Regression (found in N-10): a bare SEC1 point whose X coordinate starts with 0x3f was
    // taken for the key store's wrapped form and refused, about one key in 256.
    let mut tried = 0;
    let key = loop {
        let k = import_key();
        tried += 1;
        if public(&k)[1] == 0x3f {
            break k;
        }
        assert!(tried < 20_000, "no 0x3f key found");
    };
    let bare = public(&key);
    let mut wrapped = vec![0x04, 0x41];
    wrapped.extend_from_slice(&bare);
    for form in [&bare, &wrapped] {
        let k = nexus_aero_import::import_key(form).expect("loads");
        assert_eq!(k, *key.0.verifying_key());
        assert!(nexus_aero_import::edge::AeroGuard::new("edge-a", form).is_ok());
    }
    assert!(nexus_aero_import::import_key(&bare[..40]).is_err());
}

/// R-4: a synthetic airspace part (test data): one Class D square around a made-up field.
fn with_airspace(mut b: Value) -> Value {
    let ring = json!([
        [-97.1, 32.8],
        [-97.1, 32.9],
        [-97.0, 32.9],
        [-97.0, 32.8],
        [-97.1, 32.8]
    ]);
    b["airspace_source"] = json!({
        "publication": "FAA NASR 28-day subscription", "file": "Class_Airspace.shp",
        "sha256": "7ced9451".repeat(8), "dbf_sha256": "20251ad6".repeat(8),
        "cycle_file": "CLS_ARSP.csv", "cycle_file_sha256": "748b9bff".repeat(8),
        "licence": "Public domain (FAA digital products)", "datum": "NAD83",
        "simplify_tolerance_m": 1.0, "coordinate_decimals": 7, "records_read": 2,
        "points_read": 10, "points_stored": 10});
    let vol = |id: &str| {
        json!({
        "id": id, "ident": "DFW", "name": "TEST CLASS D", "class": "D", "sector": null,
        "floor": {"ft": 0, "reference": "SFC", "inclusive": true},
        "ceiling": {"ft": 2500, "reference": "MSL", "inclusive": true},
        "exclusion": false, "hours": "CONTINUOUS", "hours_remark": null,
        "rings": [{"hole": false, "points": ring.clone()}], "source_record": 1, "source_points": 5})
    };
    b["airspace"] = json!([vol("DFW-D-01"), vol("DFW-D-02")]);
    b["airspace_count"] = json!(2);
    b
}

#[test]
fn a_bundle_with_airspace_imports_under_the_same_rules() {
    let mut d = desk();
    let wire = seal(
        &d.key,
        &serde_json::to_vec(&with_airspace(bundle(0))).unwrap(),
    )
    .unwrap();
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    // One person alone is still refused: airspace changes none of the R-2 rules.
    let alone = run(&mut d, &wire, &officer, None);
    assert_eq!(alone.result.unwrap_err().indicator(), "NO_COSIGN");
    let r = run(&mut d, &wire, &officer, Some(&sup));
    assert!(r.result.is_ok(), "{:?}", r.result.err());
}

#[test]
fn malformed_airspace_is_refused_and_audited() {
    let mut d = desk();
    let mut bad: Vec<(&str, Value)> = Vec::new();
    let mut edit = |what: &'static str, f: &dyn Fn(&mut Value)| {
        let mut b = with_airspace(bundle(0));
        f(&mut b);
        bad.push((what, b));
    };
    edit("unclosed ring", &|b| {
        b["airspace"][0]["rings"][0]["points"][4] = json!([-97.1, 32.81]);
    });
    edit("three points", &|b| {
        b["airspace"][0]["rings"][0]["points"] =
            json!([[-97.1, 32.8], [-97.0, 32.9], [-97.1, 32.8]]);
    });
    edit("off the globe", &|b| {
        b["airspace"][0]["rings"][0]["points"][1] = json!([-197.1, 32.9]);
    });
    edit("only a hole", &|b| {
        b["airspace"][0]["rings"][0]["hole"] = json!(true)
    });
    edit("count", &|b| b["airspace_count"] = json!(3));
    edit("unsorted ids", &|b| {
        b["airspace"][1]["id"] = json!("DFW-D-00")
    });
    edit("duplicate ids", &|b| {
        b["airspace"][1]["id"] = json!("DFW-D-01")
    });
    edit("class E", &|b| b["airspace"][0]["class"] = json!("E"));
    edit("floor above ceiling", &|b| {
        b["airspace"][0]["floor"] = json!({"ft": 3000, "reference": "MSL", "inclusive": true});
    });
    edit("fractional feet", &|b| {
        b["airspace"][0]["ceiling"]["ft"] = json!(2500.5)
    });
    edit("no source", &|b| {
        b.as_object_mut().unwrap().remove("airspace_source");
    });
    edit("source only", &|b| {
        b.as_object_mut().unwrap().remove("airspace");
    });
    edit("other publication", &|b| {
        b["airspace_source"]["publication"] = json!("Somebody's map");
    });
    let (officer, sup) = (d.officer.clone(), d.pki.supervisor.clone());
    for (what, b) in bad {
        let wire = seal(&d.key, &serde_json::to_vec(&b).unwrap()).unwrap();
        let r = run(&mut d, &wire, &officer, Some(&sup));
        assert_eq!(
            r.result.unwrap_err().indicator(),
            "AERO_BUNDLE_CONTENT_INVALID",
            "{what}"
        );
        assert_audit(&r.audit, "DENY", Some("AERO_BUNDLE_CONTENT_INVALID"));
    }
    assert!(d.imp.held().is_none(), "nothing refused was held");
}

/// Unpacks one of the harness's gzip test files (no gzip library in the tree).
fn gunzip(rel: &str) -> Vec<u8> {
    let out = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(format!(
            "{}/../../test-harness/data/nasr/{rel}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .output()
        .expect("gzip");
    assert!(out.status.success(), "{rel}");
    out.stdout
}

#[test]
fn the_real_airspace_bundle_signed_in_the_key_store_imports() {
    let _token = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use nexus_aero_reference::airspace::{read_cls_arsp, read_shapefile};
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    let (cfg, pin) = match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(c), Ok(p)) => (c, p),
        _ if std::env::var_os("CI").is_some() => panic!("CI must run R-4 against the key store"),
        _ => {
            eprintln!("skipping: key store not configured");
            return;
        }
    };
    // The R-4 fixture (FAA NASR 2026-10-29, public domain): register, CLS_ARSP and the Class
    // B/C/D extract around the edge site; re-dated to the current cycle after it is built.
    let mut bundle = nexus_aero_reference::read_apt_base(&gunzip("2026-10-29/APT_BASE.csv.gz"))
        .unwrap()
        .into_bundle()
        .unwrap();
    let reading = read_shapefile(
        &gunzip("2026-10-29/Class_Airspace_DFW.shp.gz"),
        &gunzip("2026-10-29/Class_Airspace_DFW.dbf.gz"),
    )
    .unwrap();
    let table = read_cls_arsp(&gunzip("2026-10-29/CLS_ARSP.csv.gz")).unwrap();
    bundle.add_airspace(reading, &table).unwrap();
    let mut b: Value = serde_json::from_str(&bundle.to_json()).unwrap();
    b["cycle_effective"] = json!(day(-1));
    b["cycle_expires"] = json!(day(27));
    let body = serde_json::to_vec(&b).unwrap();

    let store = KeyStore::open(&cfg, &pin, "aero-import-test", &mut |e| panic!("{e}")).unwrap();
    let label = format!(
        "nad-aero-import-test-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let key = store.generate_signing_key(&label).unwrap();
    let signer = KeyStoreBundleSigner {
        store: &store,
        key: &key,
    };
    let wire = seal(&signer, &body).unwrap();
    // The same bytes with one ring left open, signed by the same real key: refused.
    let mut open = b.clone();
    open["airspace"][0]["rings"][0]["points"][0][0] = json!(-97.5);
    let bad = seal(&signer, &serde_json::to_vec(&open).unwrap()).unwrap();

    let pki = TestPki::generate().unwrap();
    let officer = pki
        .issue_card("officer", OFFICER_ROLE, "Test Data Officer 01")
        .unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let imp = Importer::new(CORE, &store.public_key(&key).unwrap(), trust).unwrap();
    let mut d = Desk {
        pki,
        officer: officer.clone(),
        key: import_key(),
        imp,
    };
    let sup = d.pki.supervisor.clone();
    let r = run(&mut d, &bad, &officer, Some(&sup));
    assert_eq!(
        r.result.unwrap_err().indicator(),
        "AERO_BUNDLE_CONTENT_INVALID"
    );
    let r = run(&mut d, &wire, &officer, Some(&sup));
    let held = r
        .result
        .expect("key-store-signed real airspace bundle imports");
    assert_eq!(held.record_count, 19_434);
    store.destroy(key).unwrap();
}
