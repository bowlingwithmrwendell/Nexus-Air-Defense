//! CORE-5 (blueprint 4.3, TC-4.3-08): a standing-by core's own copy of the state stream.
//!
//! ```text
//!   restored core (STANDBY) ──copies seq next..=last──► Picture
//!        each tick, up to COPY_PER_TICK records          │
//!                                                        ▼
//!   every seq the store holds is in the picture ──► core_resynced { copied_writes, missing_after: 0 }
//!                                                   heartbeat says resynced: true
//!   only then will the active core accept the operator's failback
//! ```
//!
//! The picture is checked against the store's own range (first..=last sequence, read from the
//! stream's leader): a gap in the copy counts as missing, and a core with anything missing is
//! not resynced.

use std::collections::BTreeMap;

/// Records copied per 50 ms tick at most, so copying never starves the heartbeat checks.
pub const COPY_PER_TICK: usize = 500;

/// A core's copy of the stream: sequence → write id.
#[derive(Debug, Default, Clone)]
pub struct Picture {
    records: BTreeMap<u64, Option<String>>,
    /// Records copied since the last [`Picture::start_resync`].
    copied: usize,
    /// The resync has been reported (once per standby period).
    reported: bool,
    /// Session tokens copied and not yet taken by the node.
    sessions: Vec<String>,
}

impl Picture {
    /// Starts a resync: from now on, what is copied counts towards `copied_writes`.
    pub fn start_resync(&mut self) {
        self.copied = 0;
        self.reported = false;
    }

    /// The next sequence to copy.
    pub fn next_seq(&self, first: u64) -> u64 {
        self.records
            .last_key_value()
            .map(|(s, _)| s + 1)
            .unwrap_or(first)
            .max(first)
    }

    /// A session record was copied (its token).
    pub fn note_session(&mut self, token: &str) {
        self.sessions.push(token.to_string());
    }

    /// The session tokens copied since the last call.
    pub fn take_sessions(&mut self) -> Vec<String> {
        std::mem::take(&mut self.sessions)
    }

    /// Adds one copied record.
    pub fn insert(&mut self, seq: u64, id: Option<String>) {
        if self.records.insert(seq, id).is_none() {
            self.copied += 1;
        }
    }

    /// Records the store holds (`first..=last`) that the picture does not.
    pub fn missing(&self, first: u64, last: u64) -> usize {
        if last == 0 || last < first {
            return 0;
        }
        let held = self.records.range(first..=last).count() as u64;
        ((last - first + 1) - held) as usize
    }

    pub fn copied(&self) -> usize {
        self.copied
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// True once, the first time nothing is missing in this standby period: the moment to
    /// log `core_resynced`.
    pub fn resynced_now(&mut self, first: u64, last: u64) -> bool {
        if !self.reported && self.missing(first, last) == 0 {
            self.reported = true;
            true
        } else {
            false
        }
    }

    /// True while the picture is complete as of the last check.
    pub fn reported(&self) -> bool {
        self.reported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_store_is_resynced_at_once() {
        let mut p = Picture::default();
        p.start_resync();
        assert_eq!(p.missing(0, 0), 0);
        assert!(p.resynced_now(0, 0));
        assert!(!p.resynced_now(0, 0), "reported once");
    }

    #[test]
    fn copying_in_order_counts_and_completes() {
        let mut p = Picture::default();
        p.start_resync();
        assert_eq!(p.next_seq(1), 1);
        for s in 1..=500 {
            p.insert(s, Some(format!("w{s}")));
        }
        assert_eq!(p.next_seq(1), 501);
        assert_eq!(p.missing(1, 700), 200);
        assert!(!p.resynced_now(1, 700));
        for s in 501..=700 {
            p.insert(s, None);
        }
        assert_eq!(p.copied(), 700);
        assert!(p.resynced_now(1, 700));
    }

    #[test]
    fn a_gap_in_the_copy_is_missing_and_blocks_the_resync() {
        let mut p = Picture::default();
        p.start_resync();
        for s in (1..=10).filter(|s| *s != 4) {
            p.insert(s, None);
        }
        assert_eq!(p.missing(1, 10), 1);
        assert!(!p.resynced_now(1, 10));
    }

    #[test]
    fn copying_the_same_record_twice_counts_once() {
        let mut p = Picture::default();
        p.start_resync();
        p.insert(1, None);
        p.insert(1, None);
        assert_eq!(p.copied(), 1);
    }

    #[test]
    fn a_new_standby_period_reports_again_and_counts_only_new_copies() {
        let mut p = Picture::default();
        p.start_resync();
        p.insert(1, None);
        assert!(p.resynced_now(1, 1));
        p.start_resync();
        assert_eq!(p.next_seq(1), 2, "keeps what it had");
        p.insert(2, None);
        assert_eq!(p.copied(), 1);
        assert!(p.resynced_now(1, 2));
    }
}
