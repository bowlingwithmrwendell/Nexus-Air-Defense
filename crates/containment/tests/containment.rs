//! A-10 (#31), tasks #171–#174: breach containment at code level.
//!
//! | Acceptance criterion / test case | Tests |
//! |---|---|
//! | TC-4.4-01 invalid mTLS certificate is a trigger | `certificate_*` |
//! | TC-4.4-02 failed verification is a trigger | `failed_verification_*` |
//! | TC-4.4-03 unauthorized binary is a trigger | `binary_*` |
//! | Tokens revoked · host micro-segmented · memory snapshot · P1 to both groups, in that order | `containment_runs_every_step_in_order_*` |
//! | Fail closed: a failed step never stops the rest, and the alert says so | `a_failed_step_*` |
//! | TC-4.4-08 every step audited, valid `security.audit.v1`, decision QUARANTINE | `containment_runs_every_step_in_order_*` |

use std::time::{SystemTime, UNIX_EPOCH};

use nexus_containment::*;
use nexus_test_pki::TestPki;
use serde_json::Value;

fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn assert_schema(ev: &Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    for k in ev.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
}

// ---- triggers -------------------------------------------------------------------------

#[test]
fn certificate_from_the_ca_in_date_is_not_a_trigger() {
    let pki = TestPki::generate().unwrap();
    let svc = pki.issue_service_cert("svc", "edge-b").unwrap();
    assert_eq!(
        check_peer_certificate(&svc.cert_der, &pki.ca.cert_der, now_s()),
        Ok(())
    );
}

#[test]
fn certificate_expired_self_signed_or_from_another_ca_is_a_trigger() {
    let pki = TestPki::generate().unwrap();
    let ca = &pki.ca.cert_der;
    let cases = [
        (&pki.expired.cert_der, "CERT_EXPIRED"),
        (&pki.rogue_ca.cert_der, "CERT_WRONG_ISSUER"), // self-signed
        (&pki.wrong_issuer.cert_der, "CERT_WRONG_ISSUER"),
    ];
    for (cert, reason) in cases {
        assert_eq!(
            check_peer_certificate(cert, ca, now_s()),
            Err(Trigger::InvalidCertificate(reason))
        );
    }
    // In date today, expired after its end; not yet valid before its start.
    let svc = pki.issue_service_cert("svc", "edge-b").unwrap();
    assert_eq!(
        check_peer_certificate(&svc.cert_der, ca, now_s() + 3 * 24 * 3600),
        Err(Trigger::InvalidCertificate("CERT_EXPIRED"))
    );
    assert_eq!(
        check_peer_certificate(&svc.cert_der, ca, now_s() - 3600),
        Err(Trigger::InvalidCertificate("CERT_NOT_YET_VALID"))
    );
    assert_eq!(
        check_peer_certificate(b"not a certificate", ca, now_s()),
        Err(Trigger::InvalidCertificate("CERT_UNREADABLE"))
    );
}

#[test]
fn certificate_with_a_forged_signature_is_a_trigger() {
    let pki = TestPki::generate().unwrap();
    let mut der = pki.issue_service_cert("svc", "edge-b").unwrap().cert_der;
    let last = der.len() - 1;
    der[last] ^= 0x01; // flip a bit inside the signature
    let r = check_peer_certificate(&der, &pki.ca.cert_der, now_s());
    assert!(
        matches!(
            r,
            Err(Trigger::InvalidCertificate(
                "CERT_SIGNATURE_INVALID" | "CERT_UNREADABLE"
            ))
        ),
        "{r:?}"
    );
}

#[test]
fn failed_verification_is_a_trigger_with_its_reason() {
    let t = Trigger::FailedVerification("TOKEN_EXPIRED");
    assert_eq!(
        (t.indicator(), t.detail().as_str()),
        ("FAILED_VERIFICATION", "TOKEN_EXPIRED")
    );
}

#[test]
fn binary_on_the_allowlist_runs_and_any_other_is_a_trigger() {
    let edge = b"nexus-edge release build".to_vec();
    let list = BinaryAllowlist::new([sha256_hex(&edge).to_uppercase()]);
    assert_eq!(list.check(&edge), Ok(()));
    let mut tampered = edge.clone();
    tampered.push(0);
    assert_eq!(
        list.check(&tampered),
        Err(Trigger::UnauthorizedBinary(sha256_hex(&tampered)))
    );
    assert!(
        BinaryAllowlist::default().check(&edge).is_err(),
        "an empty list allows nothing"
    );
}

// ---- containment ----------------------------------------------------------------------

#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    fail_segment: bool,
    fail_snapshot: bool,
}

impl Actions for Fake {
    fn revoke_tokens(&mut self, principal: Option<&str>, host: &str) -> Result<usize, String> {
        self.calls.push(format!("revoke {principal:?} {host}"));
        Ok(2)
    }
    fn segment(&mut self, host: &str, port: Option<u16>) -> Result<(), String> {
        self.calls.push(format!("segment {host} {port:?}"));
        if self.fail_segment {
            Err("enforcement point unreachable".into())
        } else {
            Ok(())
        }
    }
    fn snapshot(&mut self, host: &str) -> Result<Vec<u8>, String> {
        self.calls.push(format!("snapshot {host}"));
        if self.fail_snapshot {
            Err("capture tool missing".into())
        } else {
            Ok(b"memory image".to_vec())
        }
    }
}

fn incident() -> Incident {
    Incident {
        trigger: Trigger::UnauthorizedBinary("ab".repeat(32)),
        host: "edge-a-02".into(),
        port: None,
        principal: Some("op.ward".into()),
    }
}

#[test]
fn containment_runs_every_step_in_order_and_audits_each() {
    let mut f = Fake::default();
    let o = contain(&mut f, &incident(), SystemTime::now());
    assert_eq!(
        f.calls,
        [
            "revoke Some(\"op.ward\") edge-a-02",
            "segment edge-a-02 None",
            "snapshot edge-a-02"
        ]
    );
    assert!(o.complete);
    assert_eq!(
        o.snapshot_sha256.as_deref(),
        Some(sha256_hex(b"memory image").as_str())
    );
    // P1 to both groups, always.
    assert_eq!(o.alert["priority"], "P1");
    // Both groups by name (not via the constant, so a wrong constant is caught too).
    assert_eq!(
        o.alert["audience"],
        serde_json::json!(["Security Operations", "ATC Shift Supervisors"])
    );
    assert_eq!(o.alert["complete"], true);
    assert_eq!(o.alert["trigger"], "UNAUTHORIZED_BINARY");
    // One QUARANTINE record per step, on the host, naming the trigger and the step.
    assert_eq!(o.audit.len(), 3);
    let steps: Vec<&str> = o
        .audit
        .iter()
        .map(|a| a["threat_indicators"][1].as_str().unwrap())
        .collect();
    assert_eq!(
        steps,
        ["TOKENS_REVOKED", "HOST_SEGMENTED", "MEMORY_SNAPSHOT"]
    );
    for a in &o.audit {
        assert_eq!(a["decision"], "QUARANTINE");
        assert_eq!(a["resource"], "edge-a-02");
        assert_eq!(a["threat_indicators"][0], "UNAUTHORIZED_BINARY");
        assert_eq!(a["actor"]["principal_id"], "op.ward");
        assert_schema(a);
    }
}

#[test]
fn containment_of_one_port_names_the_port() {
    let mut f = Fake::default();
    let mut i = incident();
    i.port = Some(4222);
    let o = contain(&mut f, &i, SystemTime::now());
    assert_eq!(f.calls[1], "segment edge-a-02 Some(4222)");
    assert!(o.audit.iter().all(|a| a["resource"] == "edge-a-02:4222"));
}

#[test]
fn a_failed_step_never_stops_the_rest_and_the_alert_says_so() {
    let mut f = Fake {
        fail_segment: true,
        fail_snapshot: true,
        ..Default::default()
    };
    let o = contain(&mut f, &incident(), SystemTime::now());
    assert_eq!(f.calls.len(), 3, "a failure stopped the remaining steps");
    assert!(!o.complete);
    assert_eq!(o.alert["priority"], "P1");
    assert_eq!(o.alert["complete"], false);
    assert_eq!(
        o.alert["failed_steps"],
        serde_json::json!(["SEGMENT", "SNAPSHOT"])
    );
    assert!(o.snapshot_sha256.is_none());
    let incomplete: Vec<&Value> = o
        .audit
        .iter()
        .filter(|a| {
            a["automated_response_taken"]
                .as_str()
                .unwrap()
                .contains("CONTAINMENT_INCOMPLETE")
        })
        .collect();
    assert_eq!(incomplete.len(), 2);
}
