//! HZ-2 (#380), TC-G-05: CA blocked and a same-day expiry batch, with real certificates from the
//! test CA (E-1) and the core's real card check (`TrustStore::check_card_for`).
//!
//! Time-compressed (as ADR-011): every duration in the policy is divided by 24, so "30 days"
//! is 30 hours and the whole run fits inside the test CA's 78-hour revocation list. The clock
//! is virtual: nothing here waits, so the runs are not timing-sensitive.
//!
//! | Acceptance criterion | Test |
//! |---|---|
//! | warnings well before certificates expire | `ca_down_then_back_no_mass_lockout`, `ca_down_throughout_nothing_is_loosened` |
//! | renewal retried with backoff while the CA is down | both of the above (gaps, cap, jitter) |
//! | no mass lockout: a same-day batch is spread or warned in time | `healthy_ca_spreads_a_same_day_batch`, `ca_down_then_back_no_mass_lockout` |
//! | nothing loosened while the CA is down | `ca_down_throughout_nothing_is_loosened`, `a_returned_certificate_is_checked_before_use`, `a_stale_revocation_list_blocks_renewal` |

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_cert_renewal::{
    CaError, CardCheck, CertCheck, CertificateAuthority, Policy, Renewer, SeededJitter, HOUR_MS,
    MINUTE_MS,
};
use nexus_signin::TrustStore;
use nexus_test_pki::TestPki;
use serde_json::Value;
use x509_parser::prelude::*;

const ROLES: &[&str] = &["operator", "supervisor"];
/// Compression factor: policy days become hours.
const F: u64 = 24;
const BATCH: usize = 20;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[derive(Clone, Copy, PartialEq)]
enum Returns {
    Good,
    WrongIssuer,
    OtherHolder,
    NotLonger,
}

/// The test CA behind a switch: blocked during `down`, otherwise it renews (or misbehaves).
struct BlockableCa<'a> {
    pki: &'a TestPki,
    down: Vec<(u64, u64)>,
    lifetime_ms: u64,
    returns: Returns,
    calls: Vec<u64>,
}

impl CertificateAuthority for BlockableCa<'_> {
    fn renew(&mut self, current: &[u8], now: u64) -> Result<Vec<u8>, CaError> {
        self.calls.push(now);
        if self.down.iter().any(|(a, b)| now >= *a && now < *b) {
            return Err(CaError::Unreachable("blocked by the test".into()));
        }
        let (_, cert) = X509Certificate::from_der(current).unwrap();
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        let old_end = cert.validity().not_after.timestamp();
        let from = (now / 1000) as i64 - 300;
        let (cn, end) = match self.returns {
            Returns::WrongIssuer => return Ok(self.pki.wrong_issuer.cert_der.clone()),
            Returns::OtherHolder => ("Somebody Else".to_string(), from + 40 * 3600),
            Returns::NotLonger => (cn.to_string(), old_end),
            Returns::Good => (cn.to_string(), ((now + self.lifetime_ms) / 1000) as i64),
        };
        let c = self
            .pki
            .issue_card_valid("renewed", "operator", &cn, from, end)
            .unwrap();
        Ok(c.cert_der)
    }
}

struct Run {
    events: Vec<Value>,
}

impl Run {
    fn of(&self, kind: &str) -> Vec<&Value> {
        self.events.iter().filter(|e| e["kind"] == kind).collect()
    }
    fn alerts(&self) -> Vec<&Value> {
        self.of("alert")
    }
    fn attempts(&self, result: &str) -> Vec<&Value> {
        self.of("cert_renewal_attempt")
            .into_iter()
            .filter(|e| e["result"] == result)
            .collect()
    }
}

/// Drives the renewer from `from` to `until` (virtual ms), waking every minute, at each CA
/// attempt time, like the drill.
fn drive(
    r: &mut Renewer,
    ca: &mut BlockableCa<'_>,
    check: &dyn CertCheck,
    from: u64,
    until: u64,
) -> Run {
    let mut jitter = SeededJitter(7);
    let mut events = Vec::new();
    let mut t = from;
    while t <= until {
        events.extend(r.tick(t, ca, check, &mut jitter));
        let mut next = t + MINUTE_MS;
        if r.next_attempt_ms() > t {
            next = next.min(r.next_attempt_ms());
        }
        t = next;
    }
    Run { events }
}

struct Batch {
    pki: TestPki,
    trust: TrustStore,
    t0: u64,
    expires: u64,
    ids: Vec<String>,
    originals: Vec<Vec<u8>>,
    revoked_id: String,
}

/// `BATCH` operator cards that all expire at the same second, 40 (compressed) days ahead; the
/// last one is revoked in the CA's list.
fn batch() -> Batch {
    let pki = TestPki::generate().unwrap();
    let t0 = now_ms();
    let expires = (t0 / 1000 + 40 * 3600) * 1000;
    let mut ids = Vec::new();
    let mut originals = Vec::new();
    let mut serials = Vec::new();
    for i in 0..BATCH {
        let c = pki
            .issue_card_valid(
                "batch",
                "operator",
                &format!("Test Operator B{i:02}"),
                (t0 / 1000) as i64 - 300,
                (expires / 1000) as i64,
            )
            .unwrap();
        ids.push(format!("op-b{i:02}"));
        serials.push(c.serial.clone());
        originals.push(c.cert_der);
    }
    let crl = pki.crl_revoking(&serials[BATCH - 1..]).unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &crl).unwrap();
    let revoked_id = ids[BATCH - 1].clone();
    Batch {
        pki,
        trust,
        t0,
        expires,
        ids,
        originals,
        revoked_id,
    }
}

fn policy() -> Policy {
    Policy::PRODUCTION.compressed(F)
}

fn tracked(b: &Batch, check: &CardCheck<'_>) -> Renewer {
    let mut r = Renewer::new(policy()).unwrap();
    for (id, der) in b.ids.iter().zip(&b.originals) {
        r.track(id, der.clone(), check).unwrap();
    }
    r
}

fn tiers(run: &Run) -> Vec<String> {
    run.alerts()
        .iter()
        .map(|a| {
            format!(
                "{}{}",
                a["level"].as_str().unwrap(),
                a["priority"]
                    .as_str()
                    .map(|p| format!(" {p}"))
                    .unwrap_or_default()
            )
        })
        .collect()
}

/// Backoff while the CA is down: each delay inside `d/2..=d` for `d = base × 2^(n-1)`, capped;
/// the next attempt is exactly that delay later; the capped delays are jittered.
fn assert_backoff(run: &Run, p: &Policy) {
    let failed = run.attempts("CA_UNREACHABLE");
    assert!(failed.len() >= 10, "only {} retries", failed.len());
    for w in failed.windows(2) {
        let gap = w[1]["t_ms"].as_u64().unwrap() - w[0]["t_ms"].as_u64().unwrap();
        assert_eq!(
            gap,
            w[0]["backoff_ms"].as_u64().unwrap(),
            "retried at another time"
        );
        assert!(gap <= p.backoff_cap_ms, "retry gap {gap} over the cap");
    }
    for a in &failed {
        let n = a["failures_in_a_row"].as_u64().unwrap() as u32;
        let d = (p.backoff_base_ms << (n - 1).min(40)).min(p.backoff_cap_ms);
        let b = a["backoff_ms"].as_u64().unwrap();
        assert!(
            b >= d / 2 && b <= d,
            "failure {n}: backoff {b} outside {}..={d}",
            d / 2
        );
    }
    let capped: BTreeSet<u64> = failed
        .iter()
        .map(|a| a["backoff_ms"].as_u64().unwrap())
        .filter(|b| *b >= p.backoff_cap_ms / 2)
        .collect();
    assert!(
        capped.len() > 3,
        "capped retries are not jittered: {capped:?}"
    );
}

#[test]
fn ca_down_then_back_no_mass_lockout() {
    let b = batch();
    let check = CardCheck {
        trust: &b.trust,
        roles: ROLES,
    };
    let mut r = tracked(&b, &check);
    let p = policy();
    let back = b.expires - 12 * HOUR_MS; // "12 days" before expiry
    let mut ca = BlockableCa {
        pki: &b.pki,
        down: vec![(0, back)],
        lifetime_ms: 60 * HOUR_MS,
        returns: Returns::Good,
        calls: vec![],
    };
    let run = drive(&mut r, &mut ca, &check, b.t0, b.expires + MINUTE_MS);

    // Renewal starts at the window (30 "days" ahead), not before.
    let first = run.of("cert_renewal_attempt")[0]["t_ms"].as_u64().unwrap();
    assert!(first >= b.expires - p.renew_before_ms);
    assert!(first <= b.expires - p.renew_before_ms + p.spread_ms);
    assert_backoff(&run, &p);

    // Warnings: first well ahead, then escalating with the failures; never quieter.
    let alerts = run.alerts();
    let lead = b.expires - alerts[0]["t_ms"].as_u64().unwrap();
    assert!(lead >= 21 * HOUR_MS, "first warning only {lead} ms ahead");
    assert_eq!(tiers(&run), ["ADVISORY", "CAUTION P3", "WARNING P2"]);
    assert!(alerts[0]["reasons"]
        .as_array()
        .unwrap()
        .contains(&"MASS_EXPIRY".into()));
    assert!(alerts[2]["reasons"]
        .as_array()
        .unwrap()
        .contains(&"CA_UNREACHABLE".into()));

    // Back: every good card renewed, at least `spacing` apart, well before expiry.
    let renewed = run.attempts("RENEWED");
    assert_eq!(renewed.len(), BATCH - 1);
    let last = renewed.last().unwrap()["t_ms"].as_u64().unwrap();
    assert!(last < back + p.backoff_cap_ms + BATCH as u64 * p.spacing_ms + MINUTE_MS);
    for w in renewed.windows(2) {
        assert!(w[1]["t_ms"].as_u64().unwrap() - w[0]["t_ms"].as_u64().unwrap() >= p.spacing_ms);
    }
    assert_eq!(run.of("ca_recovered").len(), 1);

    // The revoked card was never renewed, and is refused.
    let not = run.of("cert_not_renewed");
    assert_eq!(not.len(), 1);
    assert_eq!(
        (
            not[0]["cert"].as_str().unwrap(),
            not[0]["reason"].as_str().unwrap()
        ),
        (b.revoked_id.as_str(), "REVOKED")
    );

    // No mass lockout: a second after the old expiry, every good holder is accepted, with the
    // new card; the old cards themselves are refused, as always.
    let after = b.expires + 1000;
    for (id, old) in b.ids.iter().zip(&b.originals) {
        let held = r.cert(id).unwrap();
        if *id == b.revoked_id {
            assert_eq!(
                check.check(held, b.expires - 1000).unwrap_err(),
                "CARD_CERT_REVOKED"
            );
            assert!(check.check(held, after).is_err());
            continue;
        }
        assert!(check.check(held, after).is_ok(), "{id} locked out");
        assert_eq!(check.check(old, after).unwrap_err(), "CARD_CERT_EXPIRED");
    }
}

#[test]
fn ca_down_throughout_nothing_is_loosened() {
    let b = batch();
    let check = CardCheck {
        trust: &b.trust,
        roles: ROLES,
    };
    let mut r = tracked(&b, &check);
    let p = policy();
    let mut ca = BlockableCa {
        pki: &b.pki,
        down: vec![(0, u64::MAX)],
        lifetime_ms: 60 * HOUR_MS,
        returns: Returns::Good,
        calls: vec![],
    };
    // Still accepted one second before expiry…
    let run1 = drive(&mut r, &mut ca, &check, b.t0, b.expires - 1000);
    for id in &b.ids[..BATCH - 1] {
        assert!(check.check(r.cert(id).unwrap(), b.expires - 1000).is_ok());
    }
    // …and every one refused one second after it: no grace while the CA is down.
    let run2 = drive(&mut r, &mut ca, &check, b.expires, b.expires + HOUR_MS);
    for id in &b.ids {
        let e = check
            .check(r.cert(id).unwrap(), b.expires + 1000)
            .unwrap_err();
        assert!(e == "CARD_CERT_EXPIRED", "{id}: {e}");
    }
    assert_backoff(&run1, &p);
    assert_eq!(
        tiers(&run1),
        ["ADVISORY", "CAUTION P3", "WARNING P2", "WARNING P1"]
    );
    let p1 = run1.alerts()[3]["t_ms"].as_u64().unwrap();
    assert!(b.expires - p1 >= p.p1_left_ms - MINUTE_MS);
    // Expired: noted (all of them: the revoked card was never reached while the CA was down),
    // one P1, and no more renewal attempts for them.
    assert_eq!(run2.of("cert_not_renewed").len(), BATCH);
    assert_eq!(tiers(&run2), ["WARNING P1"]);
    assert!(run2.alerts()[0]["message"]
        .as_str()
        .unwrap()
        .contains("refused until re-issued"));
    assert!(run2.of("cert_renewal_attempt").is_empty());
}

#[test]
fn a_returned_certificate_is_checked_before_use() {
    for returns in [
        Returns::WrongIssuer,
        Returns::OtherHolder,
        Returns::NotLonger,
    ] {
        let b = batch();
        let check = CardCheck {
            trust: &b.trust,
            roles: ROLES,
        };
        let mut r = Renewer::new(policy()).unwrap();
        r.track(&b.ids[0], b.originals[0].clone(), &check).unwrap();
        let mut ca = BlockableCa {
            pki: &b.pki,
            down: vec![],
            lifetime_ms: 60 * HOUR_MS,
            returns,
            calls: vec![],
        };
        let start = b.expires - 23 * HOUR_MS; // inside the window whatever the spread
        let run = drive(&mut r, &mut ca, &check, start, start + HOUR_MS);
        let bad = run.attempts("NEW_CERT_FAILED_CHECKS");
        assert_eq!(bad.len(), 1);
        assert_eq!(ca.calls.len(), 1, "a person must look; no automatic retry");
        assert_eq!(
            r.cert(&b.ids[0]).unwrap(),
            b.originals[0].as_slice(),
            "bad certificate installed"
        );
        assert_eq!(tiers(&run), ["WARNING P2"]);
        let why = bad[0]["reason"].as_str().unwrap();
        let want = match returns {
            Returns::WrongIssuer => "CARD_CERT_WRONG_ISSUER",
            Returns::OtherHolder => "NEW_CERT_DIFFERENT_HOLDER",
            _ => "NEW_CERT_NOT_LONGER",
        };
        assert_eq!(why, want);
    }
}

#[test]
fn a_stale_revocation_list_blocks_renewal() {
    let b = batch();
    // A list that ran out: nobody can say the card is not revoked, so it is not renewed.
    let short = b.pki.crl_valid_for_hours(1).unwrap();
    let trust = TrustStore::new(&b.pki.ca.cert_der, &short).unwrap();
    let check = CardCheck {
        trust: &trust,
        roles: ROLES,
    };
    let mut r = Renewer::new(policy()).unwrap();
    r.track(&b.ids[0], b.originals[0].clone(), &check).unwrap();
    let mut ca = BlockableCa {
        pki: &b.pki,
        down: vec![],
        lifetime_ms: 60 * HOUR_MS,
        returns: Returns::Good,
        calls: vec![],
    };
    let start = b.expires - 23 * HOUR_MS;
    let run = drive(&mut r, &mut ca, &check, start, start + HOUR_MS);
    assert!(
        ca.calls.is_empty(),
        "the CA was asked to renew an unverified card"
    );
    assert!(run.attempts("REVOCATION_LIST_STALE").len() > 5);
    assert!(run.attempts("RENEWED").is_empty());
}

#[test]
fn healthy_ca_spreads_a_same_day_batch() {
    let b = batch();
    let check = CardCheck {
        trust: &b.trust,
        roles: ROLES,
    };
    let mut r = tracked(&b, &check);
    let p = policy();
    let mut ca = BlockableCa {
        pki: &b.pki,
        down: vec![],
        lifetime_ms: 60 * HOUR_MS,
        returns: Returns::Good,
        calls: vec![],
    };
    // Up to an hour before expiry (later, the renewed cards' own next window would begin).
    let run = drive(&mut r, &mut ca, &check, b.t0, b.expires - HOUR_MS);
    let renewed = run.attempts("RENEWED");
    assert_eq!(renewed.len(), BATCH - 1);
    let times: Vec<u64> = renewed
        .iter()
        .map(|e| e["t_ms"].as_u64().unwrap())
        .collect();
    let span = times.iter().max().unwrap() - times.iter().min().unwrap();
    assert!(span >= p.spread_ms / 2, "renewals not spread: {span} ms");
    assert!(
        *times.iter().max().unwrap() <= b.expires - p.renew_before_ms + p.spread_ms + MINUTE_MS
    );
    // One heads-up for the batch, nothing louder: renewal finished before any warning.
    assert_eq!(tiers(&run), ["ADVISORY"]);
    assert!(run.attempts("CA_UNREACHABLE").is_empty());
    // Each renewal start is fixed by the card's id: the same after a restart.
    let again = tracked(&b, &check);
    for id in &b.ids {
        assert_eq!(again.renew_at_ms(id), tracked(&b, &check).renew_at_ms(id));
    }
}
