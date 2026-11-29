//! C-3 (#215; FR-4.2): tiered alerts, grouped and counted, acknowledged with one action.
//!
//! ```text
//!  edge events ("alert") ──► channel ──► alert service thread ──► Board ──► display frame
//!                                          │  beats every 100 ms            ("alerts": [...])
//!                                          └─ stopped or stuck: no beat ──► display thread says
//!                                             "alerting": "FAILED" (a separate path, TC-G-14);
//!                                             alerts raised meanwhile wait in the channel
//! ```
//!
//! Rules:
//! - **Three tiers**, each with its own look and sound on the console: Advisory, Caution and
//!   Warning (Warning/Critical). A level the board does not know is shown as a Warning: an
//!   unknown alert is never quieter than a known one.
//! - **Storms are grouped, never hidden** (TC-G-15): alerts with the same tier, priority and
//!   wording (numbers aside) share one line with a count. Every alert is counted; nothing is
//!   dropped. P1 sorts first, then Warning, Caution, Advisory; unacknowledged before acknowledged.
//! - **One action acknowledges a line**, recorded with the operator's name. Acknowledging means
//!   "seen", nothing more: the line stays listed, dimmed. A new alert on an acknowledged line
//!   makes it unacknowledged again, so nothing new is ever hidden behind an old acknowledgment.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// How often the alert service takes new alerts and beats.
pub const SERVICE_EVERY: Duration = Duration::from_millis(100);
/// No beat for this long and the console is told alerting has failed (TC-G-14).
pub const FAILED_AFTER_MS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    Advisory,
    Caution,
    Warning,
}

impl Tier {
    /// The edge's level words. Anything else is a Warning (never quieter than known).
    pub fn from_level(level: &str) -> Tier {
        match level.to_ascii_uppercase().as_str() {
            "ADVISORY" | "INFO" => Tier::Advisory,
            "CAUTION" => Tier::Caution,
            _ => Tier::Warning,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Advisory => "ADVISORY",
            Tier::Caution => "CAUTION",
            Tier::Warning => "WARNING",
        }
    }
}

/// One alert as raised.
#[derive(Debug, Clone, PartialEq)]
pub struct Raised {
    pub t_ms: u64,
    pub tier: Tier,
    pub priority: Option<String>,
    pub message: String,
}

impl Raised {
    /// From an edge event `{"kind":"alert","level":..,"priority":..,"message":..}`.
    pub fn from_event(e: &Value) -> Option<Raised> {
        if e.get("kind").and_then(Value::as_str) != Some("alert") {
            return None;
        }
        Some(Raised {
            t_ms: e.get("t_ms").and_then(Value::as_u64).unwrap_or(0),
            tier: Tier::from_level(e.get("level").and_then(Value::as_str).unwrap_or("")),
            priority: e
                .get("priority")
                .and_then(Value::as_str)
                .map(str::to_string),
            message: e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("(alert with no message)")
                .to_string(),
        })
    }
}

/// Who acknowledged a line, when, and how many alerts it held then.
#[derive(Debug, Clone, PartialEq)]
pub struct Ack {
    pub by: String,
    pub at_ms: u64,
    pub count: u64,
}

/// One line on the alert panel: every alert with the same tier, priority and wording.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub id: u64,
    pub tier: Tier,
    pub priority: Option<String>,
    /// The newest alert's own wording.
    pub message: String,
    pub count: u64,
    pub first_ms: u64,
    pub last_ms: u64,
    pub ack: Option<Ack>,
}

impl Line {
    /// Acknowledged, and nothing new since.
    pub fn acknowledged(&self) -> bool {
        self.ack.as_ref().is_some_and(|a| a.count == self.count)
    }

    fn p1(&self) -> bool {
        self.priority.as_deref() == Some("P1")
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "tier": self.tier.as_str(),
            "priority": self.priority,
            "message": self.message,
            "count": self.count,
            "first_ms": self.first_ms,
            "last_ms": self.last_ms,
            "acknowledged": self.acknowledged(),
            "acked_by": self.ack.as_ref().map(|a| a.by.clone()),
            "acked_at_ms": self.ack.as_ref().map(|a| a.at_ms),
            "new_since_ack": self.ack.as_ref().map_or(self.count, |a| self.count - a.count),
        })
    }
}

/// Why an acknowledgment was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AckRefused {
    NoSuchAlert,
}

impl AckRefused {
    pub fn code(&self) -> &'static str {
        match self {
            AckRefused::NoSuchAlert => "NO_SUCH_ALERT",
        }
    }
}

/// Every alert line, kept for the life of the edge process. Nothing is ever removed.
#[derive(Debug, Default)]
pub struct Board {
    lines: Vec<Line>,
    by_key: HashMap<(Tier, Option<String>, String), usize>,
    total: u64,
}

/// The wording with every run of digits as `#`, so "T00012 flagged" and "T00013 flagged" group.
pub fn key_of(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut in_digits = false;
    for c in message.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('#');
            }
            in_digits = true;
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out
}

impl Board {
    /// Adds one alert to its line (a new line if none matches). Returns the line's id.
    pub fn raise(&mut self, r: Raised) -> u64 {
        self.total += 1;
        let key = (r.tier, r.priority.clone(), key_of(&r.message));
        if let Some(&i) = self.by_key.get(&key) {
            let l = &mut self.lines[i];
            l.count += 1;
            l.message = r.message;
            l.last_ms = l.last_ms.max(r.t_ms);
            l.first_ms = l.first_ms.min(r.t_ms);
            return l.id;
        }
        let id = self.lines.len() as u64 + 1;
        self.lines.push(Line {
            id,
            tier: r.tier,
            priority: r.priority,
            message: r.message,
            count: 1,
            first_ms: r.t_ms,
            last_ms: r.t_ms,
            ack: None,
        });
        self.by_key.insert(key, self.lines.len() - 1);
        id
    }

    /// One action: acknowledges line `id` as it stands now, by `by`.
    pub fn ack(&mut self, id: u64, by: &str, now_ms: u64) -> Result<&Line, AckRefused> {
        let l = id
            .checked_sub(1)
            .and_then(|i| self.lines.get_mut(i as usize))
            .ok_or(AckRefused::NoSuchAlert)?;
        l.ack = Some(Ack {
            by: by.to_string(),
            at_ms: now_ms,
            count: l.count,
        });
        Ok(l)
    }

    #[cfg(test)]
    pub fn line(&self, id: u64) -> Option<&Line> {
        id.checked_sub(1).and_then(|i| self.lines.get(i as usize))
    }

    /// Every alert ever raised, grouped or not.
    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The panel's order: P1 first; then Warning, Caution, Advisory; unacknowledged before
    /// acknowledged; newest first.
    pub fn ordered(&self) -> Vec<&Line> {
        let mut v: Vec<&Line> = self.lines.iter().collect();
        v.sort_by(|a, b| {
            b.p1()
                .cmp(&a.p1())
                .then(b.tier.cmp(&a.tier))
                .then(a.acknowledged().cmp(&b.acknowledged()))
                .then(b.last_ms.cmp(&a.last_ms))
                .then(a.id.cmp(&b.id))
        });
        v
    }

    /// The panel as JSON: every line, in order, and the count of all alerts.
    pub fn to_json(&self) -> Value {
        json!({
            "total": self.total,
            "unacknowledged": self.lines.iter().filter(|l| !l.acknowledged()).count(),
            "lines": self.ordered().iter().map(|l| l.to_json()).collect::<Vec<_>>(),
        })
    }
}

/// The alert service: its own thread, fed by a channel, beating while it works.
pub struct Service {
    pub tx: Mutex<Sender<Raised>>,
    pub board: Arc<Mutex<Board>>,
    /// Service-clock time of the last beat.
    pub beat_ms: Arc<AtomicU64>,
    /// Harness fault: while false the service takes nothing and does not beat (TC-G-14).
    pub running: Arc<AtomicBool>,
    pub stop: Arc<AtomicBool>,
}

impl Service {
    /// Starts the alert service on the service clock `started`.
    pub fn spawn(started: Instant) -> Arc<Service> {
        let (tx, rx) = std::sync::mpsc::channel();
        let svc = Arc::new(Service {
            tx: Mutex::new(tx),
            board: Arc::new(Mutex::new(Board::default())),
            beat_ms: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicBool::new(true)),
            stop: Arc::new(AtomicBool::new(false)),
        });
        let s = svc.clone();
        std::thread::spawn(move || run(&s, &rx, started));
        svc
    }

    /// Queues one alert. It is never lost: if the service is down it waits in the channel.
    pub fn raise(&self, r: Raised) {
        let _ = self.tx.lock().unwrap().send(r);
    }

    /// OK while the service beats; FAILED once it has been silent for [`FAILED_AFTER_MS`].
    pub fn status(&self, now_ms: u64) -> &'static str {
        if now_ms.saturating_sub(self.beat_ms.load(Ordering::Relaxed)) > FAILED_AFTER_MS {
            "FAILED"
        } else {
            "OK"
        }
    }
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("alerts::Service")
            .field("beat_ms", &self.beat_ms.load(Ordering::Relaxed))
            .field("running", &self.running.load(Ordering::Relaxed))
            .finish()
    }
}

fn run(s: &Service, rx: &Receiver<Raised>, started: Instant) {
    while !s.stop.load(Ordering::Relaxed) {
        if s.running.load(Ordering::Relaxed) {
            let mut b = s.board.lock().unwrap();
            while let Ok(r) = rx.try_recv() {
                b.raise(r);
            }
            drop(b);
            s.beat_ms
                .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        std::thread::sleep(SERVICE_EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(t_ms: u64, level: &str, p: Option<&str>, msg: &str) -> Raised {
        Raised {
            t_ms,
            tier: Tier::from_level(level),
            priority: p.map(str::to_string),
            message: msg.to_string(),
        }
    }

    #[test]
    fn three_tiers_and_unknown_levels_are_warnings() {
        assert_eq!(Tier::from_level("ADVISORY"), Tier::Advisory);
        assert_eq!(Tier::from_level("caution"), Tier::Caution);
        assert_eq!(Tier::from_level("WARNING"), Tier::Warning);
        assert_eq!(Tier::from_level("CRITICAL"), Tier::Warning);
        assert_eq!(Tier::from_level("SOMETHING"), Tier::Warning);
        assert_eq!(Tier::from_level(""), Tier::Warning);
    }

    #[test]
    fn a_storm_is_grouped_and_every_alert_counted() {
        let mut b = Board::default();
        for i in 0..600u64 {
            b.raise(r(
                i,
                "CAUTION",
                None,
                &format!(
                    "EDGE-US-SW-04-T{:05}: ADS-B report disagrees with radar by 1.{i} NM",
                    i
                ),
            ));
        }
        b.raise(r(
            700,
            "WARNING",
            Some("P1"),
            "EDGE-US-SW-04: failover, standby took over",
        ));
        assert_eq!(b.total(), 601, "every alert counted");
        let lines = b.ordered();
        assert_eq!(lines.len(), 2, "600 alike alerts are one line");
        assert_eq!(lines[0].priority.as_deref(), Some("P1"), "the P1 is on top");
        assert_eq!(lines[1].count, 600);
        assert!(
            lines[1].message.contains("T00599"),
            "the newest wording is shown"
        );
    }

    #[test]
    fn order_is_p1_then_tier_then_unacknowledged_then_newest() {
        let mut b = Board::default();
        let adv = b.raise(r(10, "ADVISORY", None, "aerodrome data expires in 5 days"));
        let cau = b.raise(r(20, "CAUTION", None, "link degraded"));
        let war = b.raise(r(5, "WARNING", None, "security log unavailable"));
        let p1 = b.raise(r(1, "CAUTION", Some("P1"), "site has no healthy host"));
        let ids: Vec<u64> = b.ordered().iter().map(|l| l.id).collect();
        assert_eq!(ids, vec![p1, war, cau, adv]);
        let war2 = b.raise(r(30, "WARNING", None, "buffer write failed"));
        b.ack(war2, "sup.okafor", 31).unwrap();
        let ids: Vec<u64> = b.ordered().iter().map(|l| l.id).collect();
        assert_eq!(
            ids,
            vec![p1, war, war2, cau, adv],
            "acknowledged after unacknowledged"
        );
    }

    #[test]
    fn one_action_acknowledges_with_the_name_and_new_alerts_reopen_the_line() {
        let mut b = Board::default();
        let id = b.raise(r(1, "WARNING", None, "EDGE-US-SW-04: failover"));
        b.raise(r(2, "WARNING", None, "EDGE-US-SW-04: failover"));
        let l = b.ack(id, "sup.okafor", 3).unwrap();
        assert!(l.acknowledged());
        assert_eq!(l.ack.as_ref().unwrap().by, "sup.okafor");
        assert_eq!(b.line(id).unwrap().to_json()["acked_by"], "sup.okafor");
        b.raise(r(4, "WARNING", None, "EDGE-US-SW-04: failover"));
        let l = b.line(id).unwrap();
        assert!(
            !l.acknowledged(),
            "a new alert is never hidden behind an old acknowledgment"
        );
        assert_eq!(l.to_json()["new_since_ack"], 1);
        assert_eq!(
            b.ack(99, "sup.okafor", 5).unwrap_err(),
            AckRefused::NoSuchAlert
        );
        assert_eq!(
            b.ack(0, "sup.okafor", 5).unwrap_err(),
            AckRefused::NoSuchAlert
        );
    }

    #[test]
    fn only_alert_events_are_taken() {
        let e = json!({"kind": "alert", "t_ms": 7, "level": "CAUTION", "message": "m"});
        assert_eq!(Raised::from_event(&e).unwrap().tier, Tier::Caution);
        assert!(Raised::from_event(&json!({"kind": "status"})).is_none());
        let no_msg = json!({"kind": "alert", "level": "WARNING"});
        assert!(Raised::from_event(&no_msg)
            .unwrap()
            .message
            .contains("no message"));
    }

    #[test]
    fn a_silent_service_is_reported_failed_and_keeps_what_was_raised() {
        let started = Instant::now();
        let svc = Service::spawn(started);
        std::thread::sleep(Duration::from_millis(250));
        let now = || started.elapsed().as_millis() as u64;
        assert_eq!(svc.status(now()), "OK");
        svc.running.store(false, Ordering::Relaxed);
        svc.raise(r(
            now(),
            "WARNING",
            Some("P1"),
            "raised while alerting was down",
        ));
        std::thread::sleep(Duration::from_millis(FAILED_AFTER_MS + 300));
        assert_eq!(svc.status(now()), "FAILED");
        assert_eq!(svc.board.lock().unwrap().total(), 0, "not taken while down");
        svc.running.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(svc.status(now()), "OK");
        let b = svc.board.lock().unwrap();
        assert_eq!(b.total(), 1, "kept and delivered after restart");
        assert_eq!(b.ordered()[0].priority.as_deref(), Some("P1"));
        svc.stop.store(true, Ordering::Relaxed);
    }
}
