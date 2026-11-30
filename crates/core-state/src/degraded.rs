//! CORE-2: the degraded-core rule (blueprint 4.3, TC-4.3-05).
//!
//! A regional core is **DEGRADED** when it has lost one of its three consensus nodes for
//! more than 5 s, or its write-commit latency exceeds 50 ms for 10 s. Going DEGRADED raises
//! a Caution. The rule is pure: it is fed observations with their times, so every boundary
//! can be tested exactly.
//!
//! Boundaries, as written in the blueprint:
//! - "lost for more than 5 s": a node missing for exactly 5,000 ms is not yet DEGRADED;
//!   5,001 ms is.
//! - "exceeds 50 ms": a commit of exactly 50 ms is not slow; 50.001 ms is.
//! - "for 10 s": an unbroken run of slow commits whose first and latest are at least
//!   10,000 ms apart. One commit at or under 50 ms ends the run. Observations without a
//!   commit (no write in that interval) neither extend nor break the run.
//!
//! Recovery (proposed, for Product Owner review): HEALTHY again only after all three nodes
//! are present and no slow commit has been seen for 10 s unbroken, so a flapping node or
//! latency does not bounce the status (the same idea as the edge's rejoin rule, E-4).

use serde_json::{json, Value};

/// Consensus nodes in a regional core (ADR-016).
pub const NODES: usize = 3;
/// A node missing for more than this marks the core DEGRADED.
pub const NODE_LOST_MS: u64 = 5_000;
/// A commit slower than this counts as slow.
pub const SLOW_COMMIT_MS: f64 = 50.0;
/// Slow commits for this long mark the core DEGRADED.
pub const SLOW_FOR_MS: u64 = 10_000;
/// All good for this long returns the core to HEALTHY (proposed).
pub const RECOVER_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Healthy,
    Degraded,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Degraded => "DEGRADED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// A consensus node missing for more than 5 s.
    NodeLost,
    /// Commits above 50 ms for 10 s.
    SlowCommit,
    /// All nodes present and commits fast for 10 s.
    Recovered,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NodeLost => "NODE_LOST",
            Self::SlowCommit => "SLOW_COMMIT",
            Self::Recovered => "RECOVERED",
        }
    }
}

/// One look at the store.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Observation {
    pub at_ms: u64,
    /// Consensus nodes present and current (leader included).
    pub nodes_up: usize,
    /// The slowest write commit since the last observation, if there was a write.
    pub commit_ms: Option<f64>,
}

/// A status change.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub at_ms: u64,
    pub from: Status,
    pub to: Status,
    pub cause: Cause,
    /// Nodes present and the slow-commit run length when the change happened.
    pub nodes_up: usize,
    pub slow_for_ms: u64,
}

impl Change {
    /// The Caution raised when the core goes DEGRADED (none on recovery).
    pub fn alert(&self, core_id: &str) -> Option<Value> {
        if self.to != Status::Degraded {
            return None;
        }
        let message = match self.cause {
            Cause::NodeLost => format!(
                "Core {core_id} DEGRADED: {} of {NODES} consensus nodes present for more than {} s",
                self.nodes_up,
                NODE_LOST_MS / 1_000
            ),
            _ => format!(
                "Core {core_id} DEGRADED: write commits above {SLOW_COMMIT_MS} ms for {} s",
                self.slow_for_ms / 1_000
            ),
        };
        Some(
            json!({"kind": "alert", "t_ms": self.at_ms, "level": "CAUTION",
                    "code": "CORE_DEGRADED", "origin": "core-state", "cause": self.cause.as_str(),
                    "message": message}),
        )
    }

    /// The event logged for every change.
    pub fn event(&self, core_id: &str) -> Value {
        json!({"kind": "event", "t_ms": self.at_ms, "code": "CORE_STATUS",
               "core_id": core_id, "from": self.from.as_str(), "to": self.to.as_str(),
               "cause": self.cause.as_str(), "nodes_up": self.nodes_up,
               "slow_for_ms": self.slow_for_ms})
    }
}

/// The rule's state. Starts HEALTHY.
#[derive(Debug, Clone)]
pub struct DegradedRule {
    status: Status,
    node_missing_since: Option<u64>,
    slow_since: Option<u64>,
    good_since: Option<u64>,
}

impl Default for DegradedRule {
    fn default() -> Self {
        Self::new()
    }
}

impl DegradedRule {
    pub fn new() -> Self {
        Self {
            status: Status::Healthy,
            node_missing_since: None,
            slow_since: None,
            good_since: None,
        }
    }

    pub fn status(&self) -> Status {
        self.status
    }

    /// Feeds one observation (times must not go backwards). Returns a change, if any.
    pub fn observe(&mut self, o: Observation) -> Option<Change> {
        let at = o.at_ms;
        let missing = o.nodes_up < NODES;
        if missing {
            self.node_missing_since.get_or_insert(at);
        } else {
            self.node_missing_since = None;
        }
        match o.commit_ms {
            Some(ms) if ms > SLOW_COMMIT_MS => {
                self.slow_since.get_or_insert(at);
            }
            Some(_) => self.slow_since = None,
            None => {}
        }
        let missing_for = self.node_missing_since.map_or(0, |s| at.saturating_sub(s));
        let slow_for = self.slow_since.map_or(0, |s| at.saturating_sub(s));
        let node_trip = self.node_missing_since.is_some() && missing_for > NODE_LOST_MS;
        let slow_trip = self.slow_since.is_some() && slow_for >= SLOW_FOR_MS;

        let all_good = !missing && self.slow_since.is_none();
        if all_good {
            self.good_since.get_or_insert(at);
        } else {
            self.good_since = None;
        }

        let change = |to, cause| Change {
            at_ms: at,
            from: self.status,
            to,
            cause,
            nodes_up: o.nodes_up,
            slow_for_ms: slow_for,
        };
        let c = match self.status {
            Status::Healthy if node_trip => Some(change(Status::Degraded, Cause::NodeLost)),
            Status::Healthy if slow_trip => Some(change(Status::Degraded, Cause::SlowCommit)),
            Status::Degraded
                if self
                    .good_since
                    .is_some_and(|s| at.saturating_sub(s) >= RECOVER_MS) =>
            {
                Some(change(Status::Healthy, Cause::Recovered))
            }
            _ => None,
        };
        if let Some(c) = &c {
            self.status = c.to;
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(at_ms: u64, nodes_up: usize, commit_ms: Option<f64>) -> Observation {
        Observation {
            at_ms,
            nodes_up,
            commit_ms,
        }
    }

    /// Feeds observations every `step` ms from `from` to `to` inclusive; returns changes.
    fn run(
        r: &mut DegradedRule,
        from: u64,
        to: u64,
        step: u64,
        nodes: usize,
        commit: Option<f64>,
    ) -> Vec<Change> {
        (from..=to)
            .step_by(step as usize)
            .filter_map(|t| r.observe(obs(t, nodes, commit)))
            .collect()
    }

    #[test]
    fn a_node_missing_for_exactly_5_s_is_not_degraded_and_5_001_ms_is() {
        let mut r = DegradedRule::new();
        assert!(r.observe(obs(0, 3, Some(1.0))).is_none());
        assert!(r.observe(obs(1_000, 2, Some(1.0))).is_none());
        assert!(r.observe(obs(6_000, 2, Some(1.0))).is_none(), "exactly 5 s");
        assert_eq!(r.status(), Status::Healthy);
        let c = r.observe(obs(6_001, 2, Some(1.0))).expect("5.001 s");
        assert_eq!(
            (c.from, c.to, c.cause, c.nodes_up),
            (Status::Healthy, Status::Degraded, Cause::NodeLost, 2)
        );
        let a = c.alert("CORE-01").unwrap();
        assert_eq!(a["level"], "CAUTION");
        assert_eq!(a["code"], "CORE_DEGRADED");
        assert!(a["message"].as_str().unwrap().contains("2 of 3"));
    }

    #[test]
    fn a_node_back_before_5_s_resets_the_clock() {
        let mut r = DegradedRule::new();
        run(&mut r, 0, 4_900, 100, 2, Some(1.0));
        r.observe(obs(5_000, 3, Some(1.0)));
        // Missing again: the 5 s starts over, so 9.9 s in is only 4.9 s missing.
        assert!(run(&mut r, 5_000, 9_900, 100, 2, Some(1.0)).is_empty());
        assert_eq!(r.status(), Status::Healthy);
        assert_eq!(run(&mut r, 10_000, 10_100, 100, 2, Some(1.0)).len(), 1);
    }

    #[test]
    fn two_nodes_missing_is_also_a_lost_node() {
        let mut r = DegradedRule::new();
        let c = run(&mut r, 0, 6_000, 100, 1, None);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].cause, c[0].at_ms), (Cause::NodeLost, 5_100));
    }

    #[test]
    fn commits_of_exactly_50_ms_are_not_slow() {
        let mut r = DegradedRule::new();
        assert!(run(&mut r, 0, 60_000, 100, 3, Some(50.0)).is_empty());
        assert_eq!(r.status(), Status::Healthy);
    }

    #[test]
    fn slow_commits_for_exactly_10_s_degrade_and_9_999_ms_do_not() {
        let mut r = DegradedRule::new();
        assert!(r.observe(obs(0, 3, Some(50.001))).is_none());
        assert!(r.observe(obs(9_999, 3, Some(51.0))).is_none(), "9.999 s");
        let c = r.observe(obs(10_000, 3, Some(51.0))).expect("10 s");
        assert_eq!(
            (c.to, c.cause, c.slow_for_ms),
            (Status::Degraded, Cause::SlowCommit, 10_000)
        );
        assert!(c.alert("CORE-01").unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("above 50 ms for 10 s"));
    }

    #[test]
    fn one_fast_commit_breaks_the_slow_run() {
        let mut r = DegradedRule::new();
        run(&mut r, 0, 9_000, 100, 3, Some(80.0));
        r.observe(obs(9_100, 3, Some(49.0)));
        assert!(run(&mut r, 9_200, 19_100, 100, 3, Some(80.0)).is_empty());
        assert_eq!(r.status(), Status::Healthy);
        assert_eq!(run(&mut r, 19_200, 19_200, 100, 3, Some(80.0)).len(), 1);
    }

    #[test]
    fn intervals_without_writes_neither_extend_nor_break_a_run() {
        let mut r = DegradedRule::new();
        r.observe(obs(0, 3, Some(70.0)));
        assert!(run(&mut r, 100, 9_900, 100, 3, None).is_empty());
        let c = r.observe(obs(10_000, 3, None)).expect("run started at 0");
        assert_eq!(c.cause, Cause::SlowCommit);
    }

    #[test]
    fn recovery_needs_10_s_of_all_good_and_raises_no_alert() {
        let mut r = DegradedRule::new();
        run(&mut r, 0, 6_000, 100, 2, Some(1.0));
        assert_eq!(r.status(), Status::Degraded);
        // Back at 7 s; one more drop at 12 s restarts the 10 s.
        run(&mut r, 7_000, 11_900, 100, 3, Some(1.0));
        r.observe(obs(12_000, 2, Some(1.0)));
        assert!(run(&mut r, 12_100, 22_000, 100, 3, Some(1.0)).is_empty());
        assert_eq!(r.status(), Status::Degraded, "9.9 s of good is not enough");
        let c = run(&mut r, 22_100, 22_100, 100, 3, Some(1.0));
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].to, c[0].cause), (Status::Healthy, Cause::Recovered));
        assert!(c[0].alert("CORE-01").is_none());
        assert_eq!(c[0].event("CORE-01")["to"], "HEALTHY");
    }

    #[test]
    fn a_slow_run_keeps_the_core_degraded_after_the_node_returns() {
        let mut r = DegradedRule::new();
        run(&mut r, 0, 6_000, 100, 2, Some(60.0));
        assert_eq!(r.status(), Status::Degraded);
        assert!(run(&mut r, 6_100, 30_000, 100, 3, Some(60.0)).is_empty());
        assert_eq!(r.status(), Status::Degraded);
    }

    #[test]
    fn degraded_is_raised_once_not_every_observation() {
        let mut r = DegradedRule::new();
        let c = run(&mut r, 0, 60_000, 100, 2, Some(90.0));
        assert_eq!(c.len(), 1);
    }
}
