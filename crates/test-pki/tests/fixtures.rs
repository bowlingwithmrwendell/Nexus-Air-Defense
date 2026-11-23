//! E-1 (#58) acceptance tests: every fixture is what its name says, checked with a second,
//! independent X.509 library (x509-parser) rather than trusting the generator.

use nexus_security::issuer::{self, IssuerRefusal};
use nexus_test_pki::{TestCert, TestPki, TEST_CA_ORGANIZATION};
use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

fn parse(c: &TestCert) -> X509Certificate<'_> {
    let (rest, cert) = X509Certificate::from_der(&c.cert_der).expect("valid DER");
    assert!(rest.is_empty(), "{}: trailing bytes", c.name);
    cert
}

fn crl(pki: &TestPki) -> CertificateRevocationList<'_> {
    parse_x509_crl(&pki.crl_der).expect("valid CRL").1
}

fn signed_by(cert: &X509Certificate<'_>, ca: &X509Certificate<'_>) -> bool {
    cert.verify_signature(Some(ca.public_key())).is_ok()
}

fn unit(cert: &X509Certificate<'_>) -> String {
    cert.subject()
        .iter_organizational_unit()
        .next()
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

// ---- #74: test CA, operator and supervisor ----

#[test]
fn ca_is_a_self_signed_ca() {
    let pki = TestPki::generate().unwrap();
    let ca = parse(&pki.ca);
    assert!(ca.is_ca());
    assert!(signed_by(&ca, &ca));
    assert!(ca.validity().is_valid());
}

#[test]
fn operator_and_supervisor_cards_are_valid_and_signed_by_the_test_ca() {
    let pki = TestPki::generate().unwrap();
    let ca = parse(&pki.ca);
    for (c, role) in [(&pki.operator, "operator"), (&pki.supervisor, "supervisor")] {
        let cert = parse(c);
        assert!(signed_by(&cert, &ca), "{} not signed by test CA", c.name);
        assert!(cert.validity().is_valid(), "{} not valid now", c.name);
        assert!(!cert.is_ca(), "{} must not be a CA", c.name);
        assert_eq!(unit(&cert), role);
        assert_eq!(cert.issuer(), ca.subject());
        let eku = cert
            .extended_key_usage()
            .unwrap()
            .expect("EKU present")
            .value;
        assert!(
            eku.client_auth,
            "{} must be a client (card) certificate",
            c.name
        );
    }
}

#[test]
fn each_private_key_matches_its_certificate() {
    let pki = TestPki::generate().unwrap();
    for c in pki.certs() {
        let key = rcgen::KeyPair::from_pem(&c.key_pem).expect("key parses");
        let cert = parse(c);
        assert_eq!(
            key.public_key_raw(),
            cert.public_key().subject_public_key.data.as_ref(),
            "{}: key does not match certificate",
            c.name
        );
    }
}

#[test]
fn every_run_makes_new_keys() {
    let a = TestPki::generate().unwrap();
    let b = TestPki::generate().unwrap();
    for (x, y) in a.certs().iter().zip(b.certs().iter()) {
        assert_ne!(x.key_pem, y.key_pem, "{} key reused across runs", x.name);
        assert_ne!(x.serial, y.serial, "{} serial reused across runs", x.name);
    }
}

// ---- #75: expired, wrong-issuer, revoked and the revocation list ----

#[test]
fn expired_card_is_correctly_signed_but_out_of_date() {
    let pki = TestPki::generate().unwrap();
    let cert = parse(&pki.expired);
    assert!(
        signed_by(&cert, &parse(&pki.ca)),
        "expired card must fail on date only"
    );
    assert!(!cert.validity().is_valid());
    assert!(cert.validity().not_after < ASN1Time::now());
}

#[test]
fn wrong_issuer_card_does_not_chain_to_the_test_ca() {
    let pki = TestPki::generate().unwrap();
    let cert = parse(&pki.wrong_issuer);
    let ca = parse(&pki.ca);
    assert!(
        !signed_by(&cert, &ca),
        "wrong-issuer card must not verify against the test CA"
    );
    assert_ne!(cert.issuer(), ca.subject());
    assert!(signed_by(&cert, &parse(&pki.rogue_ca)));
    assert!(
        cert.validity().is_valid(),
        "wrong-issuer card must fail on issuer only"
    );
}

#[test]
fn revocation_list_is_signed_by_the_test_ca_and_lists_only_the_revoked_card() {
    let pki = TestPki::generate().unwrap();
    let ca = parse(&pki.ca);
    let list = crl(&pki);
    assert!(list.verify_signature(ca.public_key()).is_ok());
    assert_eq!(list.issuer(), ca.subject());
    let listed: Vec<&[u8]> = list
        .iter_revoked_certificates()
        .map(|r| r.raw_serial())
        .collect();
    assert_eq!(listed, vec![pki.revoked.serial.as_slice()]);
    assert!(!listed.contains(&pki.operator.serial.as_slice()));
    assert!(!listed.contains(&pki.supervisor.serial.as_slice()));
}

#[test]
fn revoked_card_fails_on_revocation_only() {
    let pki = TestPki::generate().unwrap();
    let cert = parse(&pki.revoked);
    assert!(signed_by(&cert, &parse(&pki.ca)));
    assert!(cert.validity().is_valid());
    assert_eq!(cert.raw_serial(), pki.revoked.serial.as_slice());
}

#[test]
fn a_new_revocation_list_can_revoke_another_card_mid_run() {
    // For A-6 (revocation pushed during a run).
    let pki = TestPki::generate().unwrap();
    let der = pki
        .crl_revoking(std::slice::from_ref(&pki.operator.serial))
        .unwrap();
    let list = parse_x509_crl(&der).unwrap().1;
    assert!(list.verify_signature(parse(&pki.ca).public_key()).is_ok());
    let listed: Vec<&[u8]> = list
        .iter_revoked_certificates()
        .map(|r| r.raw_serial())
        .collect();
    assert_eq!(listed, vec![pki.operator.serial.as_slice()]);
}

// ---- #76: usable from Rust tests and from the harness ----

#[test]
fn writes_files_and_manifest_for_the_harness() {
    let dir = std::env::temp_dir().join(format!("nad-pki-test-{}", std::process::id()));
    let pki = TestPki::generate().unwrap();
    let manifest_path = pki.write_to(&dir).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    for name in [
        "ca",
        "operator",
        "supervisor",
        "expired",
        "wrong_issuer",
        "revoked",
        "rogue_ca",
    ] {
        let entry = &manifest["certs"][name];
        assert!(
            dir.join(entry["cert"].as_str().unwrap()).is_file(),
            "{name} cert missing"
        );
        let key = dir.join(entry["key"].as_str().unwrap());
        assert!(key.is_file(), "{name} key missing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} key must be owner-only");
        }
    }
    assert!(dir.join("revocations.crl.pem").is_file());
    assert_eq!(
        manifest["revoked_serials"][0],
        nexus_test_pki::hex(&pki.revoked.serial)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn refuses_to_write_keys_inside_the_repository() {
    let inside =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target-pki-should-not-exist");
    let err = TestPki::generate().unwrap().write_to(&inside).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!inside.join("operator.key.pem").exists());
    let _ = std::fs::remove_dir(&inside);
}

#[test]
fn debug_output_never_shows_a_private_key() {
    let pki = TestPki::generate().unwrap();
    let shown = format!("{pki:?} {:?}", pki.operator);
    assert!(!shown.contains("PRIVATE KEY"));
}

// ---- #77: test CA only in test builds; production refuses its certificates ----

#[test]
fn marker_matches_the_production_check() {
    assert_eq!(TEST_CA_ORGANIZATION, issuer::TEST_CA_ORGANIZATION);
}

#[test]
fn production_build_refuses_every_certificate_the_test_pki_makes() {
    // `cargo test` builds nexus-security without `test-ca`: the production setting.
    // CI also runs this with `--features nexus-security/test-ca` to prove the test build accepts.
    let pki = TestPki::generate().unwrap();
    for c in pki.certs() {
        let got = issuer::check_issuer_allowed(&c.cert_der);
        if issuer::test_ca_accepted() {
            assert_eq!(
                got,
                Ok(()),
                "{}: test build must let test certs through",
                c.name
            );
        } else {
            assert_eq!(
                got,
                Err(IssuerRefusal::TestCaInProductionBuild),
                "{}: production must refuse",
                c.name
            );
        }
    }
}

#[test]
fn production_check_still_allows_a_certificate_from_another_ca() {
    // A certificate without the test marker is not refused by this check
    // (it still has to pass the real card check, A-1a).
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Some Real Issuer");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Not a test card");
    let cert = params.self_signed(&key).unwrap();
    assert_eq!(issuer::check_issuer_allowed(cert.der()), Ok(()));
}

// ---- E-3 (#62): service certificates for the NATS hub and leaf ----

#[test]
fn service_certificate_is_signed_by_the_test_ca_for_localhost_and_both_tls_sides() {
    let pki = TestPki::generate().unwrap();
    let svc = pki.issue_service_cert("hub", "core-hub").unwrap();
    let cert = parse(&svc);
    assert!(signed_by(&cert, &parse(&pki.ca)));
    assert!(cert.validity().is_valid());
    assert!(!cert.is_ca());
    let eku = cert.extended_key_usage().unwrap().expect("EKU").value;
    assert!(eku.server_auth && eku.client_auth);
    let san = cert.subject_alternative_name().unwrap().expect("SAN").value;
    use x509_parser::extensions::GeneralName;
    assert!(san
        .general_names
        .iter()
        .any(|n| matches!(n, GeneralName::DNSName("localhost"))));
    assert!(san
        .general_names
        .iter()
        .any(|n| matches!(n, GeneralName::IPAddress(ip) if *ip == [127, 0, 0, 1])));
    // Like every test-CA certificate, a production build refuses it.
    if !issuer::test_ca_accepted() {
        assert_eq!(
            issuer::check_issuer_allowed(&svc.cert_der),
            Err(IssuerRefusal::TestCaInProductionBuild)
        );
    }
}
