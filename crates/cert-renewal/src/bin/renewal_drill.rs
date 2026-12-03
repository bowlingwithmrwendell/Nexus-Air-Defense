//! TC-G-05 drill (HZ-2, #380): the real [`Renewer`] on a virtual clock against a simulated CA
//! that can be blocked. Used by the services harness (`tests/test_hz2_ca_down.py`).
//!
//! No certificate, key or network: a "certificate" here is a small JSON record (holder, expiry,
//! serial). The acceptance check is the same rule order as the card check (expired, then
//! revoked); the X.509 path is proven in `tests/tc_g_05.rs` with the test CA.
//!
//! ```text
//! echo '{"seed":7,"start_ms":0,"until_ms":..,"step_ms":300000,"lifetime_ms":..,
//!        "ca_down":[[from,to]],"certs":[{"id":"op-1","not_after_ms":..,"revoked":false}],
//!        "checks_at":[..]}' | nexus-renewal-drill
//! ```
//! Prints one JSON event per line: `policy`, renewal attempts, alerts, `check` results at each
//! `checks_at` time, and a final `summary`.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};

use nexus_cert_renewal::{
    CaError, CertCheck, CertificateAuthority, Identity, Policy, Renewer, SeededJitter,
};
use serde_json::{json, Value};

struct RecordCheck {
    revoked: BTreeSet<String>,
}

fn record(cert: &[u8]) -> Option<Value> {
    serde_json::from_slice(cert).ok()
}

impl CertCheck for RecordCheck {
    fn check(&self, cert: &[u8], now_ms: u64) -> Result<Identity, String> {
        let r = record(cert).ok_or("CARD_CERT_UNREADABLE")?;
        if now_ms >= r["not_after_ms"].as_u64().unwrap_or(0) {
            return Err("CARD_CERT_EXPIRED".into());
        }
        if self.revoked.contains(r["serial"].as_str().unwrap_or("")) {
            return Err("CARD_CERT_REVOKED".into());
        }
        Ok(Identity {
            principal: r["holder"].as_str().unwrap_or("").into(),
            role: "operator".into(),
        })
    }
    fn not_after_ms(&self, cert: &[u8]) -> Option<u64> {
        record(cert)?["not_after_ms"].as_u64()
    }
}

struct DrillCa {
    down: Vec<(u64, u64)>,
    lifetime_ms: u64,
    issued: u64,
}

impl CertificateAuthority for DrillCa {
    fn renew(&mut self, current: &[u8], now_ms: u64) -> Result<Vec<u8>, CaError> {
        if self.down.iter().any(|(a, b)| now_ms >= *a && now_ms < *b) {
            return Err(CaError::Unreachable("blocked by the drill".into()));
        }
        let r = record(current).ok_or_else(|| CaError::Refused("unreadable".into()))?;
        self.issued += 1;
        Ok(
            json!({"holder": r["holder"], "serial": format!("renewed-{}", self.issued),
            "not_after_ms": now_ms + self.lifetime_ms})
            .to_string()
            .into_bytes(),
        )
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("nexus-renewal-drill: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let s: Value = serde_json::from_str(&input).map_err(|e| format!("scenario: {e}"))?;
    let num = |k: &str| s[k].as_u64().ok_or(format!("scenario: {k} missing"));
    let policy = match s["compress"].as_u64() {
        Some(f) => Policy::PRODUCTION.compressed(f),
        None => Policy::PRODUCTION,
    };
    let (start, until, step) = (num("start_ms")?, num("until_ms")?, num("step_ms")?.max(1));
    let down: Vec<(u64, u64)> = s["ca_down"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|w| Some((w[0].as_u64()?, w[1].as_u64()?)))
                .collect()
        })
        .unwrap_or_default();
    let mut ca = DrillCa {
        down,
        lifetime_ms: num("lifetime_ms")?,
        issued: 0,
    };
    let mut check = RecordCheck {
        revoked: BTreeSet::new(),
    };
    let mut renewer = Renewer::new(policy.clone())?;
    let mut ids = Vec::new();
    for c in s["certs"].as_array().ok_or("scenario: certs missing")? {
        let id = c["id"].as_str().ok_or("cert id")?.to_string();
        let cert = json!({"holder": id, "serial": format!("orig-{id}"),
            "not_after_ms": c["not_after_ms"].as_u64().ok_or("cert not_after_ms")?});
        if c["revoked"].as_bool() == Some(true) {
            check.revoked.insert(format!("orig-{id}"));
        }
        renewer.track(&id, cert.to_string().into_bytes(), &check)?;
        ids.push(id);
    }
    let mut checks: Vec<u64> = s["checks_at"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    checks.sort_unstable();
    let mut checks = checks.into_iter().peekable();

    let out = io::stdout();
    let mut out = io::BufWriter::new(out.lock());
    let mut emit = |v: &Value| writeln!(out, "{v}").map_err(|e| e.to_string());
    emit(
        &json!({"kind": "policy", "renew_before_ms": policy.renew_before_ms,
        "spread_ms": policy.spread_ms, "advisory_left_ms": policy.advisory_left_ms,
        "caution_left_ms": policy.caution_left_ms, "warning_left_ms": policy.warning_left_ms,
        "p1_left_ms": policy.p1_left_ms, "fail_advisory_ms": policy.fail_advisory_ms,
        "fail_caution_ms": policy.fail_caution_ms, "fail_warning_ms": policy.fail_warning_ms,
        "backoff_base_ms": policy.backoff_base_ms, "backoff_cap_ms": policy.backoff_cap_ms,
        "spacing_ms": policy.spacing_ms, "batch_min": policy.batch_min}),
    )?;

    let mut jitter = SeededJitter(num("seed").unwrap_or(1));
    let mut attempts = 0u64;
    let mut t = start;
    while t <= until {
        for e in renewer.tick(t, &mut ca, &check, &mut jitter) {
            attempts += u64::from(e["kind"] == "cert_renewal_attempt");
            emit(&e)?;
        }
        while checks.peek().is_some_and(|c| *c <= t) {
            let at = checks.next().unwrap_or(t);
            for id in &ids {
                let cert = renewer.cert(id).unwrap_or_default();
                let result = match check.check(cert, at) {
                    Ok(_) => "ALLOW".to_string(),
                    Err(r) => r,
                };
                emit(&json!({"kind": "check", "t_ms": at, "cert": id, "result": result}))?;
            }
        }
        // Wake at the next step, the next CA attempt or the next check, whichever is first.
        let mut next = t + step;
        if renewer.next_attempt_ms() > t {
            next = next.min(renewer.next_attempt_ms());
        }
        if let Some(c) = checks.peek() {
            next = next.min((*c).max(t + 1));
        }
        t = next;
    }
    emit(&json!({"kind": "summary", "attempts": attempts, "ca_issued": ca.issued}))?;
    Ok(())
}
