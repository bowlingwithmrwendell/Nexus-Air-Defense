//! RL-7 (#481) acceptance tests: root-signed key list, rotation, expiry, floor approval.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | Offline root at the ADR-008 ceremony; root-signed release key list | `the_root_signs_the_key_list_in_the_key_store` (SoftHSM2), `a_list_not_signed_by_the_root_is_refused` |
//! | Rotation of release keys | `rotation_accepts_only_the_next_version`, `a_rotated_out_key_can_no_longer_sign` |
//! | Expiry of keys and manifests with the ADR-019 warning ladder | `the_ladder_matches_adr_019`, `warnings_name_what_expires_most_urgent_first`, `expired_blocks_new_installs_only` |
//! | Raising the floor needs Product Owner approval for that release | `raising_the_floor_needs_the_product_owners_approval`, `an_approval_never_carries_over`, `the_product_owner_is_not_a_release_officer` |
//!
//! Every key here is a throwaway made for the test run (synthetic data only, G-2 R-3).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_cert_renewal::Tier;
use nexus_release::keys::*;
use nexus_release::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::json;

struct TestKey(SigningKey);

impl ReleaseSigner for TestKey {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

fn key() -> TestKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    TestKey(SigningKey::from_slice(&b).unwrap())
}

fn public(k: &TestKey) -> Vec<u8> {
    k.0.verifying_key().to_sec1_bytes().to_vec()
}

fn at(t: &str) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(parse_utc(t).unwrap())
}

fn now() -> SystemTime {
    at("2026-12-19T12:00:00Z")
}

const LIST_EXPIRES: &str = "2027-12-31T00:00:00Z";

struct Keys {
    root: TestKey,
    officers: Vec<TestKey>,
    po: TestKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            root: key(),
            officers: vec![key(), key(), key()],
            po: key(),
        }
    }

    /// Key list `version`, with officers `ids` (indexes into `officers`) and the PO.
    fn list_wire(&self, version: u64, expires: &str, ids: &[usize]) -> Vec<u8> {
        let pubs: Vec<Vec<u8>> = ids.iter().map(|i| public(&self.officers[*i])).collect();
        let names: Vec<(String, String)> = ids
            .iter()
            .map(|i| (format!("rk-{i}"), format!("officer-{i}")))
            .collect();
        let entries: Vec<(&str, &str, &[u8])> = names
            .iter()
            .zip(&pubs)
            .map(|((id, o), pk)| (id.as_str(), o.as_str(), pk.as_slice()))
            .collect();
        let po = public(&self.po);
        let body = key_list_body_with_owner(
            version,
            parse_utc(expires).unwrap(),
            &entries,
            Some(("po-1", "product-owner", &po)),
        );
        seal_key_list(&body, &self.root.sign(&body).unwrap())
    }

    fn list(&self, version: u64, ids: &[usize]) -> KeyList {
        KeyList::open(
            &self.list_wire(version, LIST_EXPIRES, ids),
            self.root.0.verifying_key(),
            now(),
        )
        .unwrap()
    }
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn manifest(version: &str, floor: &str, rollback_to: Option<&str>, expires: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": "1.0.0",
        "version": version,
        "floor": floor,
        "rollback_to": rollback_to,
        "commit": "61b7a12c8391e9e662a66a46832f363e18f2ffe5",
        "expires": expires,
        "artefacts": [
            {"name": "nexus-edge", "size": 10, "sha256": sha('a')},
            {"name": "Cargo.lock", "size": 12, "sha256": sha('c')},
            {"name": "vendor.tar", "size": 13, "sha256": sha('d')},
        ],
        "binary_allowlist": [sha('a')],
        "pcr_baseline": {"algorithm": "sha256", "pcrs": {"0": sha('0')}},
        "replication_frame_version": 1,
        "schemas": ["telemetry.track.v3"],
    }))
    .unwrap()
}

fn signed_by(k: &Keys, m: &[u8], ids: &[usize]) -> Vec<u8> {
    let sigs: Vec<OfficerSignature> = ids
        .iter()
        .map(|i| sign(&k.officers[*i], &format!("rk-{i}"), m).unwrap())
        .collect();
    seal(m, &sigs)
}

// ---- the root and the key list --------------------------------------------------------------

#[test]
fn a_list_not_signed_by_the_root_is_refused() {
    let k = Keys::new();
    let impostor = key();
    let wire = k.list_wire(1, LIST_EXPIRES, &[0, 1, 2]);
    assert!(matches!(
        KeyList::open(&wire, impostor.0.verifying_key(), now()),
        Err(KeyListRefusal::Wire(_))
    ));
    let list = KeyList::open(&wire, k.root.0.verifying_key(), now()).unwrap();
    assert_eq!(list.keys.len(), 3);
    assert_eq!(
        list.product_owner.as_ref().unwrap().officer,
        "product-owner"
    );
}

#[test]
fn the_root_signs_the_key_list_in_the_key_store() {
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    let (cfg, pin) = match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(c), Ok(p)) => (c, p),
        (c, p) => {
            let why = c.err().or(p.err()).unwrap();
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must run the SoftHSM2 test: {why}"
            );
            eprintln!("skipping SoftHSM2 test locally: {why}");
            return;
        }
    };
    let store = KeyStore::open(&cfg, &pin, "key-ceremony-test", &mut |e| {
        panic!("unexpected audit: {e}")
    })
    .unwrap();
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = store
        .generate_signing_key(&format!("rl7-root-{n}"))
        .unwrap();
    let root_pub = public_key(&store.public_key(&root).unwrap()).unwrap();

    let (a, b) = (key(), key());
    let (pa, pb) = (public(&a), public(&b));
    let body = key_list_body(
        1,
        parse_utc(LIST_EXPIRES).unwrap(),
        &[("rk-a", "officer-a", &pa), ("rk-b", "officer-b", &pb)],
    );
    let wire = seal_key_list(&body, &store.sign(&root, &body).unwrap());
    store.destroy(root).unwrap();

    let list = KeyList::open(&wire, &root_pub, now())
        .expect("root-signed list opens with the root's public key only");
    let m = manifest("1.4.0", "1.3.0", Some("1.3.0"), "2027-03-01T00:00:00Z");
    let w = seal(
        &m,
        &[sign(&a, "rk-a", &m).unwrap(), sign(&b, "rk-b", &m).unwrap()],
    );
    assert!(verify(&w, &list, now()).is_ok());
}

// ---- rotation -------------------------------------------------------------------------------

#[test]
fn rotation_accepts_only_the_next_version() {
    let k = Keys::new();
    let held = k.list(3, &[0, 1, 2]);
    let root = k.root.0.verifying_key();
    let v4 = held
        .rotate(&k.list_wire(4, LIST_EXPIRES, &[0, 1, 2]), root, now())
        .expect("next version accepted");
    assert_eq!(v4.version, 4);
    for (v, what) in [
        (3, "replay of the held version"),
        (2, "older version"),
        (5, "skipped version"),
    ] {
        let err = held
            .rotate(&k.list_wire(v, LIST_EXPIRES, &[0, 1, 2]), root, now())
            .unwrap_err();
        assert_eq!(
            err,
            RotationRefusal::NotNextVersion { held: 3, got: v },
            "{what}"
        );
    }
    let impostor = key();
    let body = key_list_body(4, parse_utc(LIST_EXPIRES).unwrap(), &[]);
    let forged = seal_key_list(&body, &impostor.sign(&body).unwrap());
    assert!(matches!(
        held.rotate(&forged, root, now()),
        Err(RotationRefusal::List(KeyListRefusal::Wire(_)))
    ));
}

#[test]
fn a_rotated_out_key_can_no_longer_sign() {
    // Officer 2's key is replaced by a new officer 3 in list v2.
    let mut k = Keys::new();
    k.officers.push(key());
    let v1 = k.list(1, &[0, 1, 2]);
    let v2 = v1
        .rotate(
            &k.list_wire(2, LIST_EXPIRES, &[0, 1, 3]),
            k.root.0.verifying_key(),
            now(),
        )
        .unwrap();
    let m = manifest("1.4.0", "1.3.0", Some("1.3.0"), "2027-03-01T00:00:00Z");
    let old = signed_by(&k, &m, &[1, 2]);
    assert!(
        verify(&old, &v1, now()).is_ok(),
        "valid under the list it was signed for"
    );
    assert_eq!(
        verify(&old, &v2, now()).unwrap_err(),
        ReleaseRefusal::UnknownKey("rk-2".into())
    );
    assert!(verify(&signed_by(&k, &m, &[1, 3]), &v2, now()).is_ok());
}

// ---- expiry (ADR-019 ladder) ----------------------------------------------------------------

#[test]
fn the_ladder_matches_adr_019() {
    let expires = parse_utc("2027-01-31T00:00:00Z").unwrap();
    let cases = [
        ("2027-01-09T23:59:59Z", None), // 21 days + 1 s left
        ("2027-01-10T00:00:00Z", Some((Tier::Advisory, false, 21))),
        ("2027-01-17T00:00:00Z", Some((Tier::Caution, false, 14))),
        ("2027-01-24T00:00:00Z", Some((Tier::Warning, false, 7))),
        ("2027-01-29T00:00:00Z", Some((Tier::Warning, true, 2))),
        ("2027-01-30T23:00:00Z", Some((Tier::Warning, true, 0))),
        ("2027-01-31T00:00:00Z", None), // expired: a refusal, not a warning
    ];
    for (t, want) in cases {
        assert_eq!(ladder(expires, at(t)), want, "{t}");
    }
}

#[test]
fn warnings_name_what_expires_most_urgent_first() {
    let k = Keys::new();
    let list = KeyList::open(
        &k.list_wire(7, "2027-01-08T00:00:00Z", &[0, 1, 2]),
        k.root.0.verifying_key(),
        now(),
    )
    .unwrap();
    let m_soon = Manifest::parse(&manifest(
        "1.4.0",
        "1.3.0",
        Some("1.3.0"),
        "2026-12-23T00:00:00Z",
    ))
    .unwrap();
    let m_far = Manifest::parse(&manifest(
        "1.5.0",
        "1.4.0",
        Some("1.4.0"),
        "2027-06-01T00:00:00Z",
    ))
    .unwrap();
    let w = expiry_warnings(&list, &[&m_far, &m_soon], now());
    assert_eq!(w.len(), 2, "{w:?}");
    assert_eq!(
        w[0].what,
        Expiring::Manifest {
            version: Version(1, 4, 0)
        }
    );
    assert_eq!(
        (w[0].tier, w[0].p1, w[0].days_left),
        (Tier::Warning, false, 3)
    );
    assert_eq!(w[1].what, Expiring::KeyList { version: 7 });
    assert_eq!(
        (w[1].tier, w[1].p1, w[1].days_left),
        (Tier::Advisory, false, 19)
    );
    assert!(
        w[0].message()
            .starts_with("WARNING: Release 1.4.0 manifest expires in 3 day(s)"),
        "{}",
        w[0].message()
    );
    assert!(
        w[1].message().contains("Release key list v7"),
        "{}",
        w[1].message()
    );
}

#[test]
fn expired_blocks_new_installs_only() {
    let k = Keys::new();
    let list = k.list(1, &[0, 1, 2]);
    let m = manifest("1.4.0", "1.3.0", Some("1.3.0"), "2026-12-20T00:00:00Z");
    let w = signed_by(&k, &m, &[0, 1]);
    let held = verify(&w, &list, now()).expect("accepted before expiry");
    let later = at("2026-12-20T00:00:01Z");
    assert_eq!(
        verify(&w, &list, later).unwrap_err(),
        ReleaseRefusal::Expired,
        "no new install"
    );
    // The release already installed is still described by its manifest: nothing tells it to stop.
    assert!(!held.allows_install_at(later));
    assert_eq!(held.version, Version(1, 4, 0));
}

// ---- raising the floor needs the Product Owner ----------------------------------------------

#[test]
fn raising_the_floor_needs_the_product_owners_approval() {
    let k = Keys::new();
    let list = k.list(1, &[0, 1, 2]);
    let held_floor = Version(1, 2, 0);

    let normal = Manifest::parse(&manifest(
        "1.4.0",
        "1.2.0",
        Some("1.3.0"),
        "2027-03-01T00:00:00Z",
    ))
    .unwrap();
    assert!(!raises_floor(&normal, held_floor));
    assert_eq!(
        check_floor(&normal, held_floor, None, &list),
        Ok(()),
        "same floor: no approval needed"
    );

    for (what, m) in [
        (
            "floor raised",
            manifest("1.4.0", "1.3.0", Some("1.3.0"), "2027-03-01T00:00:00Z"),
        ),
        (
            "no rollback at all",
            manifest("1.4.0", "1.2.0", None, "2027-03-01T00:00:00Z"),
        ),
    ] {
        let m = Manifest::parse(&m).unwrap();
        assert!(raises_floor(&m, held_floor), "{what}");
        assert_eq!(
            check_floor(&m, held_floor, None, &list),
            Err(FloorRefusal::ApprovalMissing),
            "{what}"
        );
        let approval = approve_floor(&k.po, &m).unwrap();
        assert_eq!(
            check_floor(&m, held_floor, Some(&approval), &list),
            Ok(()),
            "{what}"
        );
        // An officer, or anyone else, cannot approve in the Product Owner's place.
        let by_officer = approve_floor(&k.officers[0], &m).unwrap();
        assert_eq!(
            check_floor(&m, held_floor, Some(&by_officer), &list),
            Err(FloorRefusal::ApprovalNotFromProductOwner),
            "{what}"
        );
    }
}

#[test]
fn an_approval_never_carries_over() {
    let k = Keys::new();
    let list = k.list(1, &[0, 1, 2]);
    let held = Version(1, 2, 0);
    let first = Manifest::parse(&manifest("1.4.0", "1.4.0", None, "2027-03-01T00:00:00Z")).unwrap();
    let approval = approve_floor(&k.po, &first).unwrap();
    for other in [
        manifest("1.5.0", "1.5.0", None, "2027-03-01T00:00:00Z"), // next release
        manifest("1.4.0", "1.4.0", None, "2027-04-01T00:00:00Z"), // same version, other manifest
    ] {
        let m = Manifest::parse(&other).unwrap();
        assert_eq!(
            check_floor(&m, held, Some(&approval), &list),
            Err(FloorRefusal::ApprovalForAnotherRelease)
        );
    }
    // A key list with no Product Owner: nobody can approve, so a floor raise cannot pass.
    let (pa, pb) = (public(&k.officers[0]), public(&k.officers[1]));
    let body = key_list_body(
        2,
        parse_utc(LIST_EXPIRES).unwrap(),
        &[("rk-0", "officer-0", &pa), ("rk-1", "officer-1", &pb)],
    );
    let no_po = KeyList::open(
        &seal_key_list(&body, &k.root.sign(&body).unwrap()),
        k.root.0.verifying_key(),
        now(),
    )
    .unwrap();
    assert_eq!(
        check_floor(&first, held, Some(&approval), &no_po),
        Err(FloorRefusal::NoProductOwnerKey)
    );
}

#[test]
fn the_product_owner_is_not_a_release_officer() {
    let k = Keys::new();
    let (pa, pb) = (public(&k.officers[0]), public(&k.officers[1]));
    let po = public(&k.po);
    let body = key_list_body_with_owner(
        1,
        parse_utc(LIST_EXPIRES).unwrap(),
        &[("rk-0", "officer-0", &pa), ("rk-1", "officer-1", &pb)],
        Some(("po-1", "officer-0", &po)),
    );
    let wire = seal_key_list(&body, &k.root.sign(&body).unwrap());
    assert_eq!(
        KeyList::open(&wire, k.root.0.verifying_key(), now()).unwrap_err(),
        KeyListRefusal::Duplicate("officer-0".into())
    );
}
