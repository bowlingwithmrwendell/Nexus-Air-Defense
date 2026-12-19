//! RL-1 (#475) acceptance tests: reproducible builds and a manifest signed 2 of 3.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | `release.manifest.v1` with every field | `a_full_manifest_parses_and_round_trips`, `the_schema_file_lists_every_field`, `bad_manifests_are_refused` |
//! | Second build must match bit for bit; a mismatch names the artefact | `identical_builds_are_accepted`, `one_byte_different_means_no_release_and_names_the_file`, `a_missing_or_extra_file_means_no_release` |
//! | 2 of 3 release officers, different people; refused with one, the same key twice, or a key not in the root-signed list | `two_of_three_different_officers_is_accepted`, `one_signature_is_refused`, `the_same_key_twice_is_refused`, `a_key_not_in_the_list_is_refused`, `one_officer_cannot_hold_two_keys` |
//! | Nothing online to sign or verify; keys in the key store | `an_officer_signs_in_the_key_store` (SoftHSM2), verify needs only the root key and the key list |
//! | Every bundle carries `Cargo.lock` and the vendored sources | `sources_must_be_in_the_bundle` |
//!
//! Every key here is a throwaway made for the test run (synthetic data only, G-2 R-3).

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_release::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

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

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(parse_utc("2026-12-19T12:00:00Z").unwrap())
}

const FAR: &str = "2027-06-30T00:00:00Z";

/// Root plus three officers' keys (a, b, c), and the root-signed list naming them.
struct Officers {
    root: TestKey,
    a: TestKey,
    b: TestKey,
    c: TestKey,
}

impl Officers {
    fn new() -> Self {
        Self {
            root: key(),
            a: key(),
            b: key(),
            c: key(),
        }
    }

    fn list_wire(&self) -> Vec<u8> {
        let (pa, pb, pc) = (public(&self.a), public(&self.b), public(&self.c));
        let body = key_list_body(
            1,
            parse_utc(FAR).unwrap(),
            &[
                ("rk-a", "officer-a", &pa),
                ("rk-b", "officer-b", &pb),
                ("rk-c", "officer-c", &pc),
            ],
        );
        seal_key_list(&body, &self.root.sign(&body).unwrap())
    }

    fn list(&self) -> KeyList {
        KeyList::open(&self.list_wire(), self.root.0.verifying_key(), now())
            .expect("key list opens")
    }
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn manifest_json() -> Value {
    json!({
        "schema_version": "1.0.0",
        "version": "1.4.0",
        "floor": "1.2.0",
        "rollback_to": "1.3.2",
        "commit": "61b7a12c8391e9e662a66a46832f363e18f2ffe5",
        "expires": FAR,
        "artefacts": [
            {"name": "nexus-edge", "size": 10, "sha256": sha('a')},
            {"name": "nexus-core", "size": 11, "sha256": sha('b')},
            {"name": "Cargo.lock", "size": 12, "sha256": sha('c')},
            {"name": "vendor.tar", "size": 13, "sha256": sha('d')},
        ],
        "binary_allowlist": [sha('a'), sha('b')],
        "pcr_baseline": {"algorithm": "sha256", "pcrs": {"0": sha('0'), "7": sha('7')}},
        "replication_frame_version": 1,
        "schemas": ["telemetry.track.v3", "system.health.v2", "security.audit.v1"],
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn signed(o: &Officers, manifest: &[u8], signers: &[(&TestKey, &str)]) -> Vec<u8> {
    let sigs: Vec<OfficerSignature> = signers
        .iter()
        .map(|(k, id)| sign(*k, id, manifest).unwrap())
        .collect();
    let _ = o;
    seal(manifest, &sigs)
}

// ---- the manifest ---------------------------------------------------------------------------

#[test]
fn a_full_manifest_parses_and_round_trips() {
    let m = Manifest::parse(&bytes(&manifest_json())).expect("valid manifest");
    assert_eq!(m.version, Version(1, 4, 0));
    assert_eq!(m.floor, Version(1, 2, 0));
    assert_eq!(m.rollback_to, Some(Version(1, 3, 2)));
    assert_eq!(m.artefacts.len(), 4);
    assert_eq!(m.binary_allowlist, vec![sha('a'), sha('b')]);
    assert_eq!(format_utc(m.expires), FAR);
    assert_eq!(
        Manifest::parse(&m.to_bytes()).unwrap(),
        m,
        "canonical bytes parse back the same"
    );

    // A "no rollback" release: rollback_to null, floor equal to the version (needs PO approval, RL-7).
    let mut v = manifest_json();
    v["rollback_to"] = Value::Null;
    v["floor"] = json!("1.4.0");
    assert_eq!(Manifest::parse(&bytes(&v)).unwrap().rollback_to, None);
}

#[test]
fn bad_manifests_are_refused() {
    type Change = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Change, &str)> = vec![
        (
            "unknown field",
            Box::new(|v| v["extra"] = json!(1)),
            "MANIFEST_UNKNOWN_FIELD:extra",
        ),
        (
            "schema version",
            Box::new(|v| v["schema_version"] = json!("2.0.0")),
            "MANIFEST_SCHEMA_VERSION",
        ),
        (
            "bad version",
            Box::new(|v| v["version"] = json!("v1.4")),
            "MANIFEST_FIELD:version",
        ),
        (
            "floor above version",
            Box::new(|v| v["floor"] = json!("1.5.0")),
            "MANIFEST_VERSION_ORDER",
        ),
        (
            "rollback below floor",
            Box::new(|v| v["rollback_to"] = json!("1.1.0")),
            "MANIFEST_VERSION_ORDER",
        ),
        (
            "rollback not older",
            Box::new(|v| v["rollback_to"] = json!("1.4.0")),
            "MANIFEST_VERSION_ORDER",
        ),
        (
            "rollback_to missing",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("rollback_to");
            }),
            "MANIFEST_FIELD:rollback_to",
        ),
        (
            "short commit",
            Box::new(|v| v["commit"] = json!("61b7a12")),
            "MANIFEST_FIELD:commit",
        ),
        (
            "bad expiry",
            Box::new(|v| v["expires"] = json!("2027-06-30")),
            "MANIFEST_FIELD:expires",
        ),
        (
            "path in name",
            Box::new(|v| v["artefacts"][0]["name"] = json!("../nexus-edge")),
            "MANIFEST_ARTEFACT_NAME:../nexus-edge",
        ),
        (
            "duplicate name",
            Box::new(|v| v["artefacts"][1]["name"] = json!("nexus-edge")),
            "MANIFEST_ARTEFACT_NAME:nexus-edge",
        ),
        (
            "upper-case hash",
            Box::new(|v| v["artefacts"][0]["sha256"] = json!(sha('A'))),
            "MANIFEST_FIELD:artefacts.sha256",
        ),
        (
            "allowlisted binary not shipped",
            Box::new(|v| v["binary_allowlist"][0] = json!(sha('e'))),
            "MANIFEST_ALLOWLIST_NOT_IN_BUNDLE",
        ),
        (
            "no PCR baseline",
            Box::new(|v| v["pcr_baseline"]["pcrs"] = json!({})),
            "MANIFEST_FIELD:pcr_baseline",
        ),
        (
            "PCR out of range",
            Box::new(|v| v["pcr_baseline"]["pcrs"] = json!({"24": sha('0')})),
            "MANIFEST_FIELD:pcr_baseline",
        ),
        (
            "frame version 0",
            Box::new(|v| v["replication_frame_version"] = json!(0)),
            "MANIFEST_FIELD:replication_frame_version",
        ),
        (
            "no schemas",
            Box::new(|v| v["schemas"] = json!([])),
            "MANIFEST_FIELD:schemas",
        ),
    ];
    for (what, change, indicator) in cases {
        let mut v = manifest_json();
        change(&mut v);
        let err = Manifest::parse(&bytes(&v)).expect_err(what);
        assert!(
            err.indicator().starts_with(indicator),
            "{what}: got {}",
            err.indicator()
        );
    }
    assert_eq!(Manifest::parse(b"not json"), Err(ManifestError::NotJson));
}

#[test]
fn sources_must_be_in_the_bundle() {
    for (i, name) in [(2, LOCK_FILE), (3, VENDOR_ARCHIVE)] {
        let mut v = manifest_json();
        v["artefacts"].as_array_mut().unwrap().remove(i);
        assert_eq!(
            Manifest::parse(&bytes(&v)),
            Err(ManifestError::SourcesMissing(name)),
            "{name}"
        );
    }
}

#[test]
fn the_schema_file_lists_every_field() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/release.manifest.v1.json");
    let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(schema["$id"], "release.manifest.v1");
    assert_eq!(schema["additionalProperties"], false);
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    let example = manifest_json();
    let mut fields: Vec<&str> = example
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    required.sort();
    fields.sort();
    assert_eq!(required, fields);
}

#[test]
fn versions_compare_as_numbers_and_times_round_trip() {
    assert!(Version::parse("1.10.0").unwrap() > Version::parse("1.9.9").unwrap());
    for bad in ["1.2", "1.2.3.4", "v1.2.3", "1.02.3", "1.-2.3", ""] {
        assert_eq!(Version::parse(bad), None, "{bad}");
    }
    for t in [
        "1970-01-01T00:00:00Z",
        "2026-12-19T12:00:00Z",
        "2028-02-29T23:59:59Z",
    ] {
        assert_eq!(format_utc(parse_utc(t).unwrap()), t);
    }
    for bad in [
        "2026-02-30T00:00:00Z",
        "2026-12-19T24:00:00Z",
        "2026-12-19 12:00:00Z",
        "2026-12-19T12:00:00+00:00",
    ] {
        assert_eq!(parse_utc(bad), None, "{bad}");
    }
}

// ---- 2 of 3, different people ---------------------------------------------------------------

#[test]
fn two_of_three_different_officers_is_accepted() {
    let o = Officers::new();
    let m = bytes(&manifest_json());
    for pair in [
        [(&o.a, "rk-a"), (&o.b, "rk-b")],
        [(&o.b, "rk-b"), (&o.c, "rk-c")],
        [(&o.c, "rk-c"), (&o.a, "rk-a")],
    ] {
        let got = verify(&signed(&o, &m, &pair), &o.list(), now()).expect("2 of 3 accepted");
        assert_eq!(got.version, Version(1, 4, 0));
    }
    let all = signed(&o, &m, &[(&o.a, "rk-a"), (&o.b, "rk-b"), (&o.c, "rk-c")]);
    assert!(
        verify(&all, &o.list(), now()).is_ok(),
        "3 of 3 accepted too"
    );
}

#[test]
fn one_signature_is_refused() {
    let o = Officers::new();
    let w = signed(&o, &bytes(&manifest_json()), &[(&o.a, "rk-a")]);
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::BelowThreshold { officers: 1 }
    );
    let bare = seal(&bytes(&manifest_json()), &[]);
    assert_eq!(
        verify(&bare, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::Unsigned
    );
}

#[test]
fn the_same_key_twice_is_refused() {
    let o = Officers::new();
    let w = signed(
        &o,
        &bytes(&manifest_json()),
        &[(&o.a, "rk-a"), (&o.a, "rk-a")],
    );
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::DuplicateKey("rk-a".into())
    );
}

#[test]
fn a_key_not_in_the_list_is_refused() {
    let o = Officers::new();
    let stranger = key();
    let m = bytes(&manifest_json());
    let w = signed(&o, &m, &[(&o.a, "rk-a"), (&stranger, "rk-x")]);
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::UnknownKey("rk-x".into())
    );
    // A stranger's signature under a listed key id does not verify.
    let w = signed(&o, &m, &[(&o.a, "rk-a"), (&stranger, "rk-b")]);
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::SignatureInvalid("rk-b".into())
    );
}

#[test]
fn one_officer_cannot_hold_two_keys() {
    let o = Officers::new();
    let (pa, pb, pc) = (public(&o.a), public(&o.b), public(&o.c));
    let body = key_list_body(
        1,
        parse_utc(FAR).unwrap(),
        &[
            ("rk-a", "officer-a", &pa),
            ("rk-b", "officer-a", &pb),
            ("rk-c", "officer-c", &pc),
        ],
    );
    let wire = seal_key_list(&body, &o.root.sign(&body).unwrap());
    let err = KeyList::open(&wire, o.root.0.verifying_key(), now()).unwrap_err();
    assert_eq!(err, KeyListRefusal::Duplicate("officer-a".into()));
}

#[test]
fn a_changed_manifest_or_a_forged_signature_is_refused() {
    let o = Officers::new();
    let m = bytes(&manifest_json());
    let good = [
        OfficerSignature::from_text(&sign(&o.a, "rk-a", &m).unwrap().to_text()).unwrap(),
        sign(&o.b, "rk-b", &m).unwrap(),
    ];

    // An artefact hash swapped after signing.
    let mut changed = manifest_json();
    changed["artefacts"][0]["sha256"] = json!(sha('f'));
    let w = seal(&bytes(&changed), &good);
    assert!(matches!(
        verify(&w, &o.list(), now()),
        Err(ReleaseRefusal::SignatureInvalid(_))
    ));

    // Two good signatures and a forged third: refused, not counted around.
    let mut forged = sign(&o.c, "rk-c", &m).unwrap();
    forged.signature[10] ^= 0x01;
    let w = seal(&m, &[good[0].clone(), good[1].clone(), forged]);
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::SignatureInvalid("rk-c".into())
    );

    for bad in [
        &b"nadrel2.00.rk-a:00"[..],
        b"nadrel1.zz.rk-a:00",
        b"nadrel1.00.no-colon",
        b"\xff",
    ] {
        assert_eq!(
            verify(bad, &o.list(), now()).unwrap_err(),
            ReleaseRefusal::Malformed
        );
    }
}

#[test]
fn the_key_list_must_come_from_the_root_and_be_in_date() {
    let o = Officers::new();
    let impostor = key();
    assert!(matches!(
        KeyList::open(&o.list_wire(), impostor.0.verifying_key(), now()),
        Err(KeyListRefusal::Wire(_))
    ));
    let late = UNIX_EPOCH + Duration::from_secs(parse_utc(FAR).unwrap());
    assert_eq!(
        KeyList::open(&o.list_wire(), o.root.0.verifying_key(), late).unwrap_err(),
        KeyListRefusal::Expired
    );
    // The key store's DER-wrapped public key form is read the same as the bare point.
    let mut wrapped = vec![0x04, 0x41];
    wrapped.extend(public(&o.a));
    assert_eq!(public_key(&wrapped), Some(*o.a.0.verifying_key()));
}

#[test]
fn an_expired_manifest_allows_no_new_install() {
    let o = Officers::new();
    let mut v = manifest_json();
    v["expires"] = json!("2026-12-01T00:00:00Z");
    let w = signed(&o, &bytes(&v), &[(&o.a, "rk-a"), (&o.b, "rk-b")]);
    assert_eq!(
        verify(&w, &o.list(), now()).unwrap_err(),
        ReleaseRefusal::Expired
    );
}

// ---- reproducible builds --------------------------------------------------------------------

fn build_dir(tag: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nad-rl1-{tag}-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, body) in files {
        std::fs::write(dir.join(name), body).unwrap();
    }
    dir
}

const FILES: [(&str, &[u8]); 4] = [
    ("nexus-edge", b"\x7fELF edge build"),
    ("nexus-core", b"\x7fELF core build"),
    ("Cargo.lock", b"# lock"),
    ("vendor.tar", b"vendored sources"),
];

#[test]
fn identical_builds_are_accepted() {
    let (a, b) = (build_dir("a", &FILES), build_dir("b", &FILES));
    let got = compare_builds(&a, &b).expect("identical builds");
    let names: Vec<&str> = got.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(
        names,
        ["Cargo.lock", "nexus-core", "nexus-edge", "vendor.tar"]
    );
    assert_eq!(got[2], Artefact::of("nexus-edge", b"\x7fELF edge build"));

    // The compared artefacts make a manifest a verifier accepts, and the files check against it.
    let inputs = ManifestInputs {
        version: "1.4.0",
        floor: "1.3.2",
        rollback_to: Some("1.3.2"),
        commit: "61b7a12c8391e9e662a66a46832f363e18f2ffe5",
        expires: FAR,
        binaries: &["nexus-edge", "nexus-core"],
        pcr_baseline: json!({"algorithm": "sha256", "pcrs": {"0": sha('0')}}),
        replication_frame_version: 1,
        schemas: vec!["telemetry.track.v3".into()],
    };
    let m = build_manifest(&inputs, &got).expect("manifest from the build");
    assert_eq!(m.check_files(&b), Ok(()));
    std::fs::write(b.join("nexus-core"), b"\x7fELF core build, patched").unwrap();
    assert!(
        matches!(m.check_files(&b), Err(BuildMismatch::Differs { name, .. }) if name == "nexus-core")
    );
}

#[test]
fn one_byte_different_means_no_release_and_names_the_file() {
    let a = build_dir("a", &FILES);
    let mut changed = FILES;
    changed[0] = ("nexus-edge", b"\x7fELF edge buile");
    let b = build_dir("b", &changed);
    let err = compare_builds(&a, &b).unwrap_err();
    assert!(
        matches!(&err, BuildMismatch::Differs { name, .. } if name == "nexus-edge"),
        "{err}"
    );
    assert!(
        err.to_string()
            .starts_with("NO RELEASE: nexus-edge differs"),
        "{err}"
    );
}

#[test]
fn a_missing_or_extra_file_means_no_release() {
    let a = build_dir("a", &FILES);
    let b = build_dir("b", &FILES[..3]);
    assert_eq!(
        compare_builds(&a, &b).unwrap_err(),
        BuildMismatch::MissingInB("vendor.tar".into())
    );
    assert_eq!(
        compare_builds(&b, &a).unwrap_err(),
        BuildMismatch::MissingInA("vendor.tar".into())
    );
    let empty = build_dir("empty", &[]);
    assert_eq!(
        compare_builds(&empty, &empty).unwrap_err(),
        BuildMismatch::Empty
    );
    // A release directory is flat: a sub-directory could hide files, so it is refused.
    let nested = build_dir("nested", &FILES);
    std::fs::create_dir(nested.join("extra")).unwrap();
    assert!(matches!(
        compare_builds(&a, &nested),
        Err(BuildMismatch::Unreadable(_))
    ));
}

// ---- signing in the key store (E-2) ---------------------------------------------------------

#[test]
fn an_officer_signs_in_the_key_store() {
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
    let store = KeyStore::open(&cfg, &pin, "release-officer-test", &mut |e| {
        panic!("unexpected audit: {e}")
    })
    .unwrap();
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let label = format!("rl1-test-{n}");
    let hsm_key = store.generate_signing_key(&label).unwrap();
    let hsm_public = store.public_key(&hsm_key).unwrap();

    let (root, b, c) = (key(), key(), key());
    let (pb, pc) = (public(&b), public(&c));
    let body = key_list_body(
        1,
        parse_utc(FAR).unwrap(),
        &[
            ("rk-hsm", "officer-a", &hsm_public),
            ("rk-b", "officer-b", &pb),
            ("rk-c", "officer-c", &pc),
        ],
    );
    let list = KeyList::open(
        &seal_key_list(&body, &root.sign(&body).unwrap()),
        root.0.verifying_key(),
        now(),
    )
    .unwrap();

    let m = bytes(&manifest_json());
    let sigs = [
        sign(
            &KeyStoreSigner {
                store: &store,
                key: &hsm_key,
            },
            "rk-hsm",
            &m,
        )
        .unwrap(),
        sign(&b, "rk-b", &m).unwrap(),
    ];
    let got = verify(&seal(&m, &sigs), &list, now());
    store.destroy(hsm_key).unwrap();
    assert_eq!(got.unwrap().version, Version(1, 4, 0));
}
