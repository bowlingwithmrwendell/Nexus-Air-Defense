//! Certificate renewal when the CA is down or many certificates expire together
//! (HZ-2, #380; FR-3.2, TC-G-05; ADR-019).
//!
//! ```text
//!  expiry ─ 30 d ─────── 23 d ── 21 d ─────── 14 d ──────── 7 d ──── 2 d ──── 0
//!          │ renewal starts │      │ ADVISORY   │ CAUTION     │ WARNING │ WARNING P1 │ expired:
//!          │ (spread over   │      │ not yet    │             │         │            │ REFUSED,
//!          │  7 days by id) │      │ renewed    │             │         │            │ like today
//!  CA down: one attempt at a time, retried after 1, 2, 4 … min, capped at 60 min, jittered;
//!           failing for 1 h ─► ADVISORY · 24 h ─► CAUTION · 72 h ─► WARNING (whichever is higher)
//!  CA back: renewals one every 6 s, most urgent first; each new certificate is checked first
//! ```
//!
//! **Nothing is loosened.** This module never decides whether a certificate is accepted: the
//! card check ([`nexus_signin::TrustStore::check_card_for`]) does, unchanged. There is no grace
//! period, no setting that extends a certificate, and no cached result. An expired certificate
//! is refused while the CA is down, exactly as at any other time, and a revoked one is never
//! renewed. Protection against a mass lockout comes from renewing early, spreading the
//! renewals, retrying, and warning people in time.
//!
//! Every function takes the time as an argument (Unix milliseconds), so tests run on a
//! virtual clock and production passes the wall clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use nexus_signin::TrustStore;
use serde_json::{json, Value};
use x509_parser::prelude::*;

/// One minute, hour and day in milliseconds.
pub const MINUTE_MS: u64 = 60_000;
pub const HOUR_MS: u64 = 60 * MINUTE_MS;
pub const DAY_MS: u64 = 24 * HOUR_MS;

/// When renewal starts, when warnings are raised, and how retries back off (ADR-019).
///
/// There is deliberately no field that makes any certificate last longer or be accepted
/// later: the policy only decides *when to renew* and *when to warn*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Renewal may start this long before a certificate expires.
    pub renew_before_ms: u64,
    /// Each certificate's start is moved later by a fixed amount in `0..spread` (from its id),
    /// so a batch that expires the same day does not reach the CA at the same moment.
    pub spread_ms: u64,
    /// Not yet renewed with this much time left: ADVISORY, CAUTION, WARNING, WARNING P1.
    pub advisory_left_ms: u64,
    pub caution_left_ms: u64,
    pub warning_left_ms: u64,
    pub p1_left_ms: u64,
    /// The CA failing for this long: ADVISORY, CAUTION, WARNING.
    pub fail_advisory_ms: u64,
    pub fail_caution_ms: u64,
    pub fail_warning_ms: u64,
    /// Retry delay after the first failure, doubled each failure, never above the cap.
    pub backoff_base_ms: u64,
    pub backoff_cap_ms: u64,
    /// At least this long between two renewals (once the CA answers): at most 10 a minute.
    pub spacing_ms: u64,
    /// This many certificates expiring the same (UTC) day is a batch: ADVISORY as soon as its
    /// renewal window opens, even if all is well.
    pub batch_min: usize,
}

impl Policy {
    /// The proposed production values (ADR-019).
    pub const PRODUCTION: Policy = Policy {
        renew_before_ms: 30 * DAY_MS,
        spread_ms: 7 * DAY_MS,
        advisory_left_ms: 21 * DAY_MS,
        caution_left_ms: 14 * DAY_MS,
        warning_left_ms: 7 * DAY_MS,
        p1_left_ms: 2 * DAY_MS,
        fail_advisory_ms: HOUR_MS,
        fail_caution_ms: 24 * HOUR_MS,
        fail_warning_ms: 72 * HOUR_MS,
        backoff_base_ms: MINUTE_MS,
        backoff_cap_ms: HOUR_MS,
        spacing_ms: 6_000,
        batch_min: 10,
    };

    /// The same policy with every duration divided by `factor` (time-compressed tests, as
    /// ADR-011). Spacing and backoff never go below 1 ms.
    pub fn compressed(&self, factor: u64) -> Policy {
        let f = factor.max(1);
        let d = |v: u64| (v / f).max(1);
        Policy {
            renew_before_ms: d(self.renew_before_ms),
            spread_ms: d(self.spread_ms),
            advisory_left_ms: d(self.advisory_left_ms),
            caution_left_ms: d(self.caution_left_ms),
            warning_left_ms: d(self.warning_left_ms),
            p1_left_ms: d(self.p1_left_ms),
            fail_advisory_ms: d(self.fail_advisory_ms),
            fail_caution_ms: d(self.fail_caution_ms),
            fail_warning_ms: d(self.fail_warning_ms),
            backoff_base_ms: d(self.backoff_base_ms),
            backoff_cap_ms: d(self.backoff_cap_ms),
            spacing_ms: d(self.spacing_ms),
            batch_min: self.batch_min,
        }
    }

    /// Refuses a policy that would warn too late or retry in a way the rules forbid.
    pub fn validate(&self) -> Result<(), String> {
        let ordered = |name: &str, a: u64, b: u64| {
            if a > b {
                Ok(())
            } else {
                Err(format!("{name}: {a} ms must be more than {b} ms"))
            }
        };
        ordered(
            "renew_before > advisory_left",
            self.renew_before_ms,
            self.advisory_left_ms,
        )?;
        // Every renewal starts before the first warning would be raised.
        ordered(
            "renew_before - spread > advisory_left",
            self.renew_before_ms.saturating_sub(self.spread_ms),
            self.advisory_left_ms,
        )?;
        ordered(
            "advisory_left > caution_left",
            self.advisory_left_ms,
            self.caution_left_ms,
        )?;
        ordered(
            "caution_left > warning_left",
            self.caution_left_ms,
            self.warning_left_ms,
        )?;
        ordered(
            "warning_left > p1_left",
            self.warning_left_ms,
            self.p1_left_ms,
        )?;
        ordered("p1_left > 0", self.p1_left_ms, 0)?;
        ordered(
            "fail_caution > fail_advisory",
            self.fail_caution_ms,
            self.fail_advisory_ms,
        )?;
        ordered(
            "fail_warning > fail_caution",
            self.fail_warning_ms,
            self.fail_caution_ms,
        )?;
        ordered("backoff_base > 0", self.backoff_base_ms, 0)?;
        ordered("spacing > 0", self.spacing_ms, 0)?;
        if self.backoff_cap_ms < self.backoff_base_ms {
            return Err("backoff_cap must be at least backoff_base".into());
        }
        // A down CA is retried at least once before the first escalation.
        if self.backoff_cap_ms > self.fail_advisory_ms {
            return Err("backoff_cap must not be more than fail_advisory".into());
        }
        if self.batch_min < 2 {
            return Err("batch_min must be at least 2".into());
        }
        Ok(())
    }

    /// The retry delay after `failures` failures in a row (1 or more): `d = base × 2^(n-1)`,
    /// capped, then "equal jitter": somewhere in `d/2 ..= d`. Never zero, never above the cap.
    pub fn backoff_ms(&self, failures: u32, random: u64) -> u64 {
        let shift = failures.saturating_sub(1).min(40);
        let d = self
            .backoff_base_ms
            .saturating_mul(1u64 << shift)
            .min(self.backoff_cap_ms);
        let half = d / 2;
        (d - half) + random % (half + 1)
    }

    /// The fixed extra delay before this certificate's renewal starts (0..spread).
    pub fn spread_offset_ms(&self, id: &str) -> u64 {
        if self.spread_ms == 0 {
            0
        } else {
            fnv1a64(id.as_bytes()) % self.spread_ms
        }
    }
}

/// The C-3 alert tiers (ADR-012). Ordered: Advisory < Caution < Warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Advisory,
    Caution,
    Warning,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Advisory => "ADVISORY",
            Tier::Caution => "CAUTION",
            Tier::Warning => "WARNING",
        }
    }
}

/// Who a certificate is for, as the card check read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub principal: String,
    pub role: String,
}

/// The acceptance check. Production uses [`CardCheck`], the core's one card check.
pub trait CertCheck {
    /// Accepts or refuses `cert` at `now_ms`. A refusal is its audit indicator, e.g.
    /// `CARD_CERT_EXPIRED`, `CARD_CERT_REVOKED`, `REVOCATION_LIST_STALE`.
    fn check(&self, cert: &[u8], now_ms: u64) -> Result<Identity, String>;
    /// When the certificate expires (Unix ms), read from the certificate itself.
    fn not_after_ms(&self, cert: &[u8]) -> Option<u64>;
}

/// [`CertCheck`] with the core's card check: CA root, signature, dates, revocation list in
/// date, not revoked, a card with one of `roles`. Unchanged by HZ-2.
pub struct CardCheck<'a> {
    pub trust: &'a TrustStore,
    pub roles: &'a [&'a str],
}

impl CertCheck for CardCheck<'_> {
    fn check(&self, cert: &[u8], now_ms: u64) -> Result<Identity, String> {
        self.trust
            .check_card_for(cert, (now_ms / 1000) as i64, self.roles)
            .map(|(principal, role)| Identity { principal, role })
            .map_err(|r| r.indicator().to_string())
    }

    fn not_after_ms(&self, cert: &[u8]) -> Option<u64> {
        x509_not_after_ms(cert)
    }
}

/// A certificate's `notAfter` (Unix ms), without checking anything else.
pub fn x509_not_after_ms(cert_der: &[u8]) -> Option<u64> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    u64::try_from(cert.validity().not_after.timestamp())
        .ok()
        .map(|s| s * 1000)
}

/// Why the CA did not renew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaError {
    /// No answer (down, blocked, timed out). Retried with backoff.
    Unreachable(String),
    /// The CA answered no. Not retried automatically: a person must look (fail closed).
    Refused(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaError::Unreachable(e) => write!(f, "CA unreachable: {e}"),
            CaError::Refused(e) => write!(f, "CA refused: {e}"),
        }
    }
}

/// The certificate authority. Production: FreeIPA (not wired in HZ-2, see ADR-019).
pub trait CertificateAuthority {
    /// Asks for a new certificate for the same holder as `current`.
    fn renew(&mut self, current: &[u8], now_ms: u64) -> Result<Vec<u8>, CaError>;
}

/// Random numbers for the jitter.
pub trait Jitter {
    fn next_u64(&mut self) -> u64;
}

/// Jitter from the operating system. If it cannot be read, the jitter is the most cautious
/// value (the full delay), so a failure only ever makes the retry later, never sooner.
pub struct OsJitter;

impl Jitter for OsJitter {
    fn next_u64(&mut self) -> u64 {
        getrandom::u64().unwrap_or(u64::MAX)
    }
}

/// Repeatable jitter for tests and drills (SplitMix64).
pub struct SeededJitter(pub u64);

impl Jitter for SeededJitter {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Waiting for, or in, its renewal window.
    Pending,
    /// Expired without renewal: refused by the card check until a person re-issues it.
    Expired,
    /// Revoked: never renewed.
    Revoked,
    /// The CA refused, or what it returned failed the checks: a person must look.
    Stopped(String),
}

#[derive(Debug, Clone)]
struct Tracked {
    id: String,
    cert: Vec<u8>,
    not_after_ms: u64,
    renew_at_ms: u64,
    state: State,
    attempts: u32,
}

/// Watches a set of certificates and renews them (one instance per node or per CA client).
pub struct Renewer {
    policy: Policy,
    certs: Vec<Tracked>,
    next_attempt_ms: u64,
    failures: u32,
    failing_since_ms: Option<u64>,
    /// Highest (tier, P1) already raised for each expiry day, so an alert is raised when it
    /// gets worse, not every tick.
    raised: BTreeMap<u64, (Tier, bool)>,
    expired_raised: BTreeSet<u64>,
}

impl Renewer {
    /// Refuses a policy that fails [`Policy::validate`].
    pub fn new(policy: Policy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            policy,
            certs: Vec::new(),
            next_attempt_ms: 0,
            failures: 0,
            failing_since_ms: None,
            raised: BTreeMap::new(),
            expired_raised: BTreeSet::new(),
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Starts watching a certificate. Refuses one whose expiry cannot be read, or a duplicate id.
    pub fn track(&mut self, id: &str, cert: Vec<u8>, check: &dyn CertCheck) -> Result<(), String> {
        if self.certs.iter().any(|c| c.id == id) {
            return Err(format!("{id} is already tracked"));
        }
        let not_after_ms = check
            .not_after_ms(&cert)
            .ok_or_else(|| format!("{id}: expiry date unreadable"))?;
        self.certs.push(Tracked {
            id: id.to_string(),
            renew_at_ms: self.renew_at(id, not_after_ms),
            cert,
            not_after_ms,
            state: State::Pending,
            attempts: 0,
        });
        Ok(())
    }

    /// The certificate currently held for `id` (renewed or not).
    pub fn cert(&self, id: &str) -> Option<&[u8]> {
        self.certs
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.cert.as_slice())
    }

    /// When this certificate's renewal may start (Unix ms).
    pub fn renew_at_ms(&self, id: &str) -> Option<u64> {
        self.certs
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.renew_at_ms)
    }

    /// The earliest time the next CA attempt may happen (for a driver to sleep until).
    pub fn next_attempt_ms(&self) -> u64 {
        self.next_attempt_ms
    }

    /// Consecutive failed attempts right now (0 once the CA answers).
    pub fn failures(&self) -> u32 {
        self.failures
    }

    fn renew_at(&self, id: &str, not_after_ms: u64) -> u64 {
        not_after_ms.saturating_sub(self.policy.renew_before_ms) + self.policy.spread_offset_ms(id)
    }

    /// One step at `now_ms`: notes expiries, makes at most one CA attempt, raises alerts.
    /// Returns the events (renewal attempts, alerts, …) as JSON, ready for the event log.
    pub fn tick(
        &mut self,
        now_ms: u64,
        ca: &mut dyn CertificateAuthority,
        check: &dyn CertCheck,
        jitter: &mut dyn Jitter,
    ) -> Vec<Value> {
        let mut events = Vec::new();
        self.note_expiries(now_ms, &mut events);
        if now_ms >= self.next_attempt_ms {
            self.attempt(now_ms, ca, check, jitter, &mut events);
        }
        self.alerts(now_ms, &mut events);
        events
    }

    fn note_expiries(&mut self, now_ms: u64, events: &mut Vec<Value>) {
        for c in &mut self.certs {
            if c.state == State::Pending && now_ms >= c.not_after_ms {
                c.state = State::Expired;
                events.push(
                    json!({"kind": "cert_not_renewed", "t_ms": now_ms, "cert": c.id,
                    "reason": "EXPIRED", "not_after_ms": c.not_after_ms}),
                );
            }
        }
    }

    /// The most urgent certificate whose renewal window is open.
    fn next_due(&self, now_ms: u64) -> Option<usize> {
        self.certs
            .iter()
            .enumerate()
            .filter(|(_, c)| c.state == State::Pending && c.renew_at_ms <= now_ms)
            .min_by(|(_, a), (_, b)| (a.not_after_ms, &a.id).cmp(&(b.not_after_ms, &b.id)))
            .map(|(i, _)| i)
    }

    fn attempt(
        &mut self,
        now_ms: u64,
        ca: &mut dyn CertificateAuthority,
        check: &dyn CertCheck,
        jitter: &mut dyn Jitter,
        events: &mut Vec<Value>,
    ) {
        // Local checks first; a certificate that must not be renewed is set aside and the
        // next one is tried, without asking the CA.
        let (i, holder) = loop {
            let Some(i) = self.next_due(now_ms) else {
                return;
            };
            let c = &mut self.certs[i];
            match check.check(&c.cert, now_ms) {
                Ok(holder) => break (i, holder),
                Err(r) if r == "CARD_CERT_REVOKED" => {
                    c.state = State::Revoked;
                    events.push(json!({"kind": "cert_not_renewed", "t_ms": now_ms,
                        "cert": c.id, "reason": "REVOKED"}));
                }
                Err(r) if r == "CARD_CERT_EXPIRED" => {
                    c.state = State::Expired;
                    events.push(json!({"kind": "cert_not_renewed", "t_ms": now_ms,
                        "cert": c.id, "reason": "EXPIRED", "not_after_ms": c.not_after_ms}));
                }
                // Without a revocation list in date, nobody can say the certificate is not
                // revoked, so it is not renewed now. Retried like an unreachable CA.
                Err(r) if r == "REVOCATION_LIST_STALE" => {
                    c.attempts += 1;
                    let id = c.id.clone();
                    self.failed(now_ms, &id, "REVOCATION_LIST_STALE", jitter, events);
                    return;
                }
                Err(r) => {
                    c.state = State::Stopped(r.clone());
                    events.push(json!({"kind": "cert_not_renewed", "t_ms": now_ms,
                        "cert": c.id, "reason": r}));
                    self.stopped_alert(now_ms, i, events);
                }
            }
        };
        self.certs[i].attempts += 1;
        let id = self.certs[i].id.clone();
        let old_not_after = self.certs[i].not_after_ms;
        match ca.renew(&self.certs[i].cert, now_ms) {
            Ok(new_cert) => {
                self.answered(now_ms, events);
                // The new certificate must pass the same card check, for the same holder,
                // and last longer. Otherwise it is not used.
                let new_not_after = check.not_after_ms(&new_cert).unwrap_or(0);
                let verdict = match check.check(&new_cert, now_ms) {
                    Ok(who) if who != holder => Err("NEW_CERT_DIFFERENT_HOLDER".to_string()),
                    Ok(_) if new_not_after <= old_not_after => {
                        Err("NEW_CERT_NOT_LONGER".to_string())
                    }
                    Ok(_) => Ok(()),
                    Err(r) => Err(r),
                };
                let c = &mut self.certs[i];
                match verdict {
                    Ok(()) => {
                        events.push(json!({"kind": "cert_renewal_attempt", "t_ms": now_ms,
                            "cert": id, "attempt": c.attempts, "result": "RENEWED",
                            "old_not_after_ms": old_not_after,
                            "new_not_after_ms": new_not_after}));
                        c.cert = new_cert;
                        c.not_after_ms = new_not_after;
                        c.attempts = 0;
                        c.renew_at_ms = new_not_after.saturating_sub(self.policy.renew_before_ms)
                            + self.policy.spread_offset_ms(&id);
                    }
                    Err(r) => {
                        events.push(json!({"kind": "cert_renewal_attempt", "t_ms": now_ms,
                            "cert": id, "attempt": c.attempts,
                            "result": "NEW_CERT_FAILED_CHECKS", "reason": r}));
                        c.state = State::Stopped(format!("NEW_CERT_FAILED_CHECKS: {r}"));
                        self.stopped_alert(now_ms, i, events);
                    }
                }
            }
            Err(CaError::Refused(reason)) => {
                self.answered(now_ms, events);
                let c = &mut self.certs[i];
                events.push(json!({"kind": "cert_renewal_attempt", "t_ms": now_ms,
                    "cert": id, "attempt": c.attempts, "result": "CA_REFUSED",
                    "reason": reason}));
                c.state = State::Stopped(format!("CA_REFUSED: {reason}"));
                self.stopped_alert(now_ms, i, events);
            }
            Err(CaError::Unreachable(_)) => {
                self.failed(now_ms, &id, "CA_UNREACHABLE", jitter, events);
            }
        }
    }

    /// The CA answered: the backoff ends, and renewals continue at the steady spacing.
    fn answered(&mut self, now_ms: u64, events: &mut Vec<Value>) {
        if let Some(since) = self.failing_since_ms.take() {
            events.push(json!({"kind": "ca_recovered", "t_ms": now_ms,
                "down_ms": now_ms - since, "failed_attempts": self.failures}));
        }
        self.failures = 0;
        self.next_attempt_ms = now_ms + self.policy.spacing_ms;
    }

    fn failed(
        &mut self,
        now_ms: u64,
        id: &str,
        result: &str,
        jitter: &mut dyn Jitter,
        events: &mut Vec<Value>,
    ) {
        self.failures += 1;
        let since = *self.failing_since_ms.get_or_insert(now_ms);
        let backoff = self.policy.backoff_ms(self.failures, jitter.next_u64());
        self.next_attempt_ms = now_ms + backoff;
        let attempt = self
            .certs
            .iter()
            .find(|c| c.id == id)
            .map_or(0, |c| c.attempts);
        events.push(
            json!({"kind": "cert_renewal_attempt", "t_ms": now_ms, "cert": id,
            "attempt": attempt, "result": result, "failures_in_a_row": self.failures,
            "failing_for_ms": now_ms - since, "backoff_ms": backoff,
            "next_attempt_ms": self.next_attempt_ms}),
        );
    }

    fn stopped_alert(&self, now_ms: u64, i: usize, events: &mut Vec<Value>) {
        let c = &self.certs[i];
        events.push(alert(
            now_ms,
            Tier::Warning,
            "P2",
            format!(
                "Certificate renewal stopped for {}: needs a person (expires {})",
                c.id,
                date(c.not_after_ms)
            ),
            json!({"cert": c.id, "reason": "RENEWAL_STOPPED"}),
        ));
    }

    fn alerts(&mut self, now_ms: u64, events: &mut Vec<Value>) {
        let p = &self.policy;
        // Pending certificates grouped by the UTC day they expire.
        let mut days: BTreeMap<u64, Vec<&Tracked>> = BTreeMap::new();
        for c in self.certs.iter().filter(|c| c.state == State::Pending) {
            days.entry(c.not_after_ms / DAY_MS).or_default().push(c);
        }
        for (day, group) in days {
            let first = group.iter().map(|c| c.not_after_ms).min().unwrap_or(0);
            let left = first.saturating_sub(now_ms);
            let mut reasons = Vec::new();
            let mut tier = None;
            let mut raise = |t: Tier, why: &'static str| {
                tier = tier.max(Some(t));
                reasons.push(why);
            };
            if left <= p.warning_left_ms {
                raise(Tier::Warning, "EXPIRY_NEAR");
            } else if left <= p.caution_left_ms {
                raise(Tier::Caution, "EXPIRY_NEAR");
            } else if left <= p.advisory_left_ms {
                raise(Tier::Advisory, "EXPIRY_NEAR");
            }
            let window_open = group.iter().any(|c| c.renew_at_ms <= now_ms);
            let failing_for = self.failing_since_ms.map(|s| now_ms - s);
            if let (true, Some(f)) = (window_open, failing_for) {
                if f >= p.fail_warning_ms {
                    raise(Tier::Warning, "CA_UNREACHABLE");
                } else if f >= p.fail_caution_ms {
                    raise(Tier::Caution, "CA_UNREACHABLE");
                } else if f >= p.fail_advisory_ms {
                    raise(Tier::Advisory, "CA_UNREACHABLE");
                }
            }
            if group.len() >= p.batch_min && now_ms + p.renew_before_ms >= first {
                raise(Tier::Advisory, "MASS_EXPIRY");
            }
            let Some(tier) = tier else { continue };
            let p1 = tier == Tier::Warning && left <= p.p1_left_ms;
            let rank = (tier, p1);
            if self.raised.get(&day).is_some_and(|r| *r >= rank) {
                continue;
            }
            self.raised.insert(day, rank);
            let priority = match (tier, p1) {
                (_, true) => "P1",
                (Tier::Warning, _) => "P2",
                (Tier::Caution, _) => "P3",
                (Tier::Advisory, _) => "",
            };
            let ca = match failing_for {
                Some(f) if window_open => {
                    format!("; CA unreachable for {} h, retrying", f / HOUR_MS)
                }
                _ => String::new(),
            };
            events.push(alert(
                now_ms,
                tier,
                priority,
                format!(
                    "Certificates: {} expire on {} (in {} days), not yet renewed{ca}",
                    group.len(),
                    date(first),
                    left / DAY_MS
                ),
                json!({"expiry_day": date(first), "count": group.len(), "reasons": reasons}),
            ));
        }
        // Certificates that expired without renewal: one P1 per day, at the first expiry, with
        // how many more of that day are still not renewed. They are refused now.
        let mut expired: BTreeMap<u64, usize> = BTreeMap::new();
        for c in self.certs.iter().filter(|c| c.state == State::Expired) {
            *expired.entry(c.not_after_ms / DAY_MS).or_default() += 1;
        }
        for (day, n) in expired {
            if self.expired_raised.insert(day) {
                let more = self
                    .certs
                    .iter()
                    .filter(|c| c.state == State::Pending && c.not_after_ms / DAY_MS == day)
                    .count();
                events.push(alert(
                    now_ms,
                    Tier::Warning,
                    "P1",
                    format!(
                        "Certificates expiring on {}: {n} expired without renewal, {more} more not yet renewed; each is refused until re-issued",
                        date(day * DAY_MS)
                    ),
                    json!({"expiry_day": date(day * DAY_MS), "count": n, "more": more,
                        "reasons": ["EXPIRED"]}),
                ));
            }
        }
    }
}

fn alert(t_ms: u64, tier: Tier, priority: &str, message: String, extra: Value) -> Value {
    let mut e = json!({"kind": "alert", "t_ms": t_ms, "level": tier.as_str(),
        "source": "cert-renewal", "message": message});
    if !priority.is_empty() {
        e["priority"] = json!(priority);
    }
    if let (Some(e), Value::Object(x)) = (e.as_object_mut(), extra) {
        e.extend(x);
    }
    e
}

/// `YYYY-MM-DD` (UTC) for Unix ms (civil-from-days, H. Hinnant).
pub fn date(ms: u64) -> String {
    let z = (ms / DAY_MS) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// FNV-1a, 64 bit: a fixed, documented spread offset per certificate id (no randomness, so a
/// restart does not move anyone's renewal date).
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_policy_is_valid_and_documented() {
        let p = Policy::PRODUCTION;
        p.validate().unwrap();
        assert_eq!(p.renew_before_ms, 30 * DAY_MS);
        assert_eq!(p.advisory_left_ms, 21 * DAY_MS);
        assert_eq!(p.backoff_cap_ms, HOUR_MS);
        Policy::PRODUCTION.compressed(24).validate().unwrap();
    }

    #[test]
    fn policies_that_warn_too_late_are_refused() {
        let mut p = Policy::PRODUCTION;
        p.spread_ms = 10 * DAY_MS; // renewals would start after the first warning
        assert!(p.validate().is_err());
        let mut p = Policy::PRODUCTION;
        p.backoff_cap_ms = 2 * HOUR_MS; // no retry before the first escalation
        assert!(p.validate().is_err());
        let mut p = Policy::PRODUCTION;
        p.caution_left_ms = 25 * DAY_MS;
        assert!(p.validate().is_err());
    }

    #[test]
    fn backoff_doubles_is_capped_and_jittered() {
        let p = Policy::PRODUCTION;
        assert_eq!(p.backoff_ms(1, 0), 30_000);
        assert_eq!(p.backoff_ms(1, 30_000), 60_000);
        for n in 1..=30u32 {
            let d = (MINUTE_MS << (n - 1).min(20)).min(HOUR_MS);
            for r in [0, 1, 12_345, u64::MAX] {
                let b = p.backoff_ms(n, r);
                assert!(
                    b >= d / 2 && b <= d,
                    "failure {n}: {b} not in {}..={d}",
                    d / 2
                );
            }
        }
        assert_eq!(p.backoff_ms(1000, u64::MAX), p.backoff_ms(1000, u64::MAX));
        let mut j = SeededJitter(1);
        let capped: BTreeSet<u64> = (0..20).map(|_| p.backoff_ms(20, j.next_u64())).collect();
        assert!(capped.len() > 10, "jitter missing: {capped:?}");
    }

    #[test]
    fn spread_is_fixed_per_id_and_inside_the_window() {
        let p = Policy::PRODUCTION;
        let offsets: Vec<u64> = (0..200)
            .map(|i| p.spread_offset_ms(&format!("op-{i}")))
            .collect();
        assert!(offsets.iter().all(|o| *o < p.spread_ms));
        assert_eq!(p.spread_offset_ms("op-7"), offsets[7]);
        let (lo, hi) = (offsets.iter().min().unwrap(), offsets.iter().max().unwrap());
        assert!(
            hi - lo > 6 * DAY_MS,
            "200 ids should cover most of the 7 days"
        );
    }

    #[test]
    fn dates_are_utc_calendar_days() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_675_200_000), "2026-12-31");
        assert_eq!(date(951_782_400_000), "2000-02-29");
    }
}
