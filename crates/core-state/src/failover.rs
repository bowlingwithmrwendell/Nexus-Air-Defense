//! CORE-3 (ADR-017): one core's failover role, as a pure state machine.
//!
//! ```text
//!   STANDBY ──primary silent 500 ms──► SERVING ──lease confirmed──► ACTIVE
//!      ▲  (or primary DEGRADED and          │ consoles served at once;      writes accepted
//!      │   handing over)                    │ writes buffered
//!      └──── another core holds the lease ──┘
//!   ACTIVE ──own core DEGRADED──► HANDING_OVER ──lease released──► STANDBY
//! ```
//!
//! Times are milliseconds on one monotonic clock. The caller feeds events and acts on the
//! returned [`Action`]s (start serving, claim the lease, accept writes, release the lease).

/// The other core is presumed lost after this much heartbeat silence.
pub const HEARTBEAT_SILENCE_MS: u64 = 500;
/// The active core sends a heartbeat this often.
pub const HEARTBEAT_EVERY_MS: u64 = 100;
/// A core handing over releases the lease once it sees the other core serving, or after
/// this long if it does not.
pub const HANDOVER_WAIT_MS: u64 = 1_000;
/// CORE-5 failback only: how long the core handing back waits for the restored primary to
/// answer before it calls the failback off. Longer than [`HANDOVER_WAIT_MS`]: the core
/// handing back is healthy and keeps serving and holding the lease while it waits, so
/// waiting costs nothing, and the restored site's store may be electing a leader (SP-7).
pub const FAILBACK_WAIT_MS: u64 = 5_000;
/// A standby that has just started waits this long for a serving peer before it treats
/// silence as loss, so it does not race the primary that is still starting. Hearing a
/// serving peer ends the grace at once; if no core ever serves, it takes over after this.
pub const STARTUP_GRACE_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Building the picture, not serving consoles, not writing.
    Standby,
    /// Serving consoles (picture live); writes buffered until the lease is confirmed.
    Serving,
    /// Holds the ACTIVE lease: serving and writing.
    Active,
    /// Own core degraded: releasing the lease to the other core.
    HandingOver,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Standby => "STANDBY",
            Role::Serving => "SERVING",
            Role::Active => "ACTIVE",
            Role::HandingOver => "HANDING_OVER",
        }
    }
    pub fn serves(self) -> bool {
        matches!(self, Role::Serving | Role::Active | Role::HandingOver)
    }
    pub fn writes(self) -> bool {
        self == Role::Active
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A heartbeat from the other core, with the role it reports.
    Heartbeat { at_ms: u64, role: Role },
    /// Time passes (checked every 50 ms).
    Tick { at_ms: u64 },
    /// The lease claim was confirmed by the store's majority.
    LeaseConfirmed { at_ms: u64 },
    /// The lease is held by the other core (claim lost the compare-and-set).
    LeaseHeldByOther { at_ms: u64 },
    /// This core's own degraded rule (CORE-2) went DEGRADED.
    SelfDegraded { at_ms: u64 },
    /// The lease release was confirmed.
    LeaseReleased { at_ms: u64 },
    /// CORE-5: a supervisor's failback to the restored primary was accepted (checked by the
    /// caller: supervisor, primary resynced and stable). Only an ACTIVE core acts on it.
    FailbackApproved { at_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Begin serving consoles; logs `core_failover_complete` (RTO at the operator's screen).
    StartServing { cause: String },
    /// Stop serving consoles.
    StopServing,
    /// Claim the ACTIVE lease (compare-and-set) and keep retrying until it resolves.
    ClaimLease,
    /// Writes may now be acknowledged; flush the buffer. Logs `core_writes_resumed`.
    AcceptWrites,
    /// Step the store's leadership away if held here, then release the lease.
    ReleaseLease,
    /// CORE-5: the restored primary did not take over in time: stay active (lease kept).
    FailbackAborted,
    /// CORE-5: the lease was released to the restored primary: failback complete.
    FailbackComplete,
}

#[derive(Debug, Clone)]
pub struct Failover {
    role: Role,
    /// Last heartbeat from the other core while it was serving, or when this core last
    /// became STANDBY. Silence is timed from here: a peer that is only standing by does
    /// not count as a peer that serves.
    quiet_since_ms: u64,
    /// When this core began handing over.
    handover_ms: u64,
    /// Last heartbeat from the other core, in any role (it is running).
    peer_heard_ms: Option<u64>,
    /// CORE-5: the current handover is a failback: abort instead of releasing to nobody.
    failback: bool,
}

impl Failover {
    /// `active` true for the core that starts holding the lease (the primary).
    pub fn new(active: bool, now_ms: u64) -> Self {
        Self {
            role: if active { Role::Active } else { Role::Standby },
            quiet_since_ms: if active {
                now_ms
            } else {
                now_ms + STARTUP_GRACE_MS - HEARTBEAT_SILENCE_MS
            },
            handover_ms: 0,
            peer_heard_ms: None,
            failback: false,
        }
    }

    /// When a handover gives up waiting. A degraded handover releases after
    /// [`HANDOVER_WAIT_MS`]. A failback calls itself off after 1 s only if the restored
    /// primary has also gone silent (lost again); a primary that is still running but slow
    /// to answer (its store electing a leader) gets [`FAILBACK_WAIT_MS`] (SP-7).
    fn handover_due(&self, at_ms: u64) -> bool {
        let waited = at_ms.saturating_sub(self.handover_ms);
        if !self.failback {
            return waited >= HANDOVER_WAIT_MS;
        }
        waited >= FAILBACK_WAIT_MS || (waited >= HANDOVER_WAIT_MS && !self.peer_alive(at_ms))
    }

    /// Feeds a heartbeat received at `at_ms` but read at `now_ms` (the caller's loop may
    /// fall behind, for example during a store election). A beat older than
    /// [`HEARTBEAT_SILENCE_MS`] only says the other core was running: it never starts a
    /// takeover or a release, because the other core may have changed its mind since
    /// (SP-7: a failback called off one second earlier was still taken up).
    pub fn on_beat_seen_at(&mut self, at_ms: u64, role: Role, now_ms: u64) -> Vec<Action> {
        if now_ms.saturating_sub(at_ms) > HEARTBEAT_SILENCE_MS {
            if self.peer_heard_ms.is_none_or(|t| t < at_ms) {
                self.peer_heard_ms = Some(at_ms);
            }
            return vec![];
        }
        self.on(Event::Heartbeat { at_ms, role })
    }

    /// CORE-5: true while a failback is under way.
    pub fn failing_back(&self) -> bool {
        self.role == Role::HandingOver && self.failback
    }

    /// True if the other core was heard within [`HEARTBEAT_SILENCE_MS`]: there is someone to
    /// hand over to. Handing over to a core that is not running would only stop service:
    /// both cores share one store, so the other core could not be better off (CORE-5 found
    /// this: 12 s into a site outage the surviving core handed over to nobody).
    pub fn peer_alive(&self, at_ms: u64) -> bool {
        self.peer_heard_ms
            .is_some_and(|t| at_ms.saturating_sub(t) <= HEARTBEAT_SILENCE_MS)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// Ends the start-up grace: the standby has seen the other core holding the lease, so
    /// that core has started, and silence from now on means loss after the usual 500 ms.
    pub fn end_startup_grace(&mut self, at_ms: u64) {
        if self.quiet_since_ms > at_ms {
            self.quiet_since_ms = at_ms;
        }
    }

    /// True while the start-up grace is still running at `at_ms`.
    pub fn in_startup_grace(&self, at_ms: u64) -> bool {
        self.quiet_since_ms > at_ms
    }

    pub fn on(&mut self, e: Event) -> Vec<Action> {
        use Action::*;
        match (self.role, e) {
            (me, Event::Heartbeat { at_ms, role }) => {
                self.peer_heard_ms = Some(at_ms);
                if role.serves() {
                    self.quiet_since_ms = at_ms;
                }
                match (me, role) {
                    // The other core is handing over to us: take over without waiting.
                    (Role::Standby, Role::HandingOver) => {
                        self.role = Role::Serving;
                        vec![
                            StartServing {
                                cause: "PLANNED_HANDOVER".into(),
                            },
                            ClaimLease,
                        ]
                    }
                    // Handing over, and the other core now serves: release the lease.
                    (Role::HandingOver, Role::Serving | Role::Active) => {
                        self.handover_ms = u64::MAX / 2;
                        vec![ReleaseLease]
                    }
                    _ => vec![],
                }
            }
            (Role::Standby, Event::Tick { at_ms }) => {
                let quiet = at_ms.saturating_sub(self.quiet_since_ms);
                // Exactly 500 ms without a serving peer is not yet "lost"; 501 ms is.
                if quiet > HEARTBEAT_SILENCE_MS {
                    self.role = Role::Serving;
                    vec![
                        StartServing {
                            cause: format!("PRIMARY_SILENT {quiet} ms"),
                        },
                        ClaimLease,
                    ]
                } else {
                    vec![]
                }
            }
            (Role::HandingOver, Event::Tick { at_ms })
                if self.handover_ms < u64::MAX / 2 && self.handover_due(at_ms) =>
            {
                if self.failback {
                    // CORE-5: the restored primary did not take over. This core is healthy
                    // and still holds the lease: stay active rather than leave nobody serving.
                    self.role = Role::Active;
                    self.failback = false;
                    return vec![FailbackAborted];
                }
                // Nobody took over in time: release anyway; whoever is left claims it.
                self.handover_ms = u64::MAX / 2;
                vec![ReleaseLease]
            }
            (Role::Active, Event::FailbackApproved { at_ms }) => {
                // Keep serving and holding the lease; the primary takes over on seeing
                // HANDING_OVER, as in any planned handover.
                self.role = Role::HandingOver;
                self.handover_ms = at_ms;
                self.failback = true;
                vec![]
            }
            (Role::Serving, Event::LeaseConfirmed { .. }) => {
                self.role = Role::Active;
                vec![AcceptWrites]
            }
            (
                Role::Serving | Role::Active | Role::HandingOver,
                Event::LeaseHeldByOther { at_ms },
            ) => {
                // The other core holds the lease (it was alive and active after all, or it
                // took over while this core was cut off): stop serving and writing at once.
                self.role = Role::Standby;
                self.quiet_since_ms = at_ms;
                self.failback = false;
                vec![StopServing]
            }
            (Role::Active, Event::SelfDegraded { at_ms }) if !self.peer_alive(at_ms) => {
                // Nobody to hand over to: stay active (serving and writing).
                vec![]
            }
            (Role::Active, Event::SelfDegraded { at_ms }) => {
                // Keep serving; the other core takes over on seeing HANDING_OVER.
                self.role = Role::HandingOver;
                self.handover_ms = at_ms;
                vec![]
            }
            (Role::HandingOver, Event::LeaseReleased { at_ms }) => {
                self.role = Role::Standby;
                self.quiet_since_ms = at_ms;
                if std::mem::take(&mut self.failback) {
                    vec![StopServing, FailbackComplete]
                } else {
                    vec![StopServing]
                }
            }
            _ => vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    fn hb(f: &mut Failover, at_ms: u64) -> Vec<Action> {
        f.on(Event::Heartbeat {
            at_ms,
            role: Role::Active,
        })
    }

    #[test]
    fn exactly_500_ms_of_silence_is_not_lost_and_501_ms_is() {
        let mut f = Failover::new(false, 0);
        hb(&mut f, 1_000);
        assert!(f.on(Event::Tick { at_ms: 1_500 }).is_empty());
        assert_eq!(f.role(), Role::Standby);
        let a = f.on(Event::Tick { at_ms: 1_501 });
        assert_eq!(f.role(), Role::Serving);
        assert!(matches!(&a[0], StartServing { cause } if cause == "PRIMARY_SILENT 501 ms"));
        assert_eq!(a[1], ClaimLease);
    }

    #[test]
    fn steady_heartbeats_keep_the_standby_standing_by() {
        let mut f = Failover::new(false, 0);
        for t in (0..60_000).step_by(100) {
            hb(&mut f, t);
            assert!(f.on(Event::Tick { at_ms: t + 50 }).is_empty());
        }
        assert_eq!(f.role(), Role::Standby);
    }

    #[test]
    fn serving_comes_first_and_writes_only_after_the_lease() {
        let mut f = Failover::new(false, 0);
        hb(&mut f, 0);
        f.on(Event::Tick { at_ms: 600 });
        assert!(
            f.role().serves() && !f.role().writes(),
            "serving, writes paused"
        );
        // A JetStream election can hold the lease for seconds: still serving meanwhile.
        for t in (650..8_000).step_by(50) {
            assert!(f.on(Event::Tick { at_ms: t }).is_empty());
            assert_eq!(f.role(), Role::Serving);
        }
        assert_eq!(
            f.on(Event::LeaseConfirmed { at_ms: 8_000 }),
            vec![AcceptWrites]
        );
        assert!(f.role().writes());
    }

    #[test]
    fn losing_the_lease_race_stands_the_core_down() {
        let mut f = Failover::new(false, 0);
        hb(&mut f, 0);
        assert_eq!(f.on(Event::Tick { at_ms: 600 }).len(), 2);
        assert_eq!(
            f.on(Event::LeaseHeldByOther { at_ms: 700 }),
            vec![StopServing]
        );
        assert_eq!(f.role(), Role::Standby);
        assert!(!f.role().writes());
    }

    #[test]
    fn a_degraded_active_core_hands_over_and_the_standby_takes_over_at_once() {
        let mut a = Failover::new(true, 0);
        let mut b = Failover::new(false, 0);
        hb(&mut b, 0);
        a.on(Event::Heartbeat {
            at_ms: 50,
            role: Role::Standby,
        });
        assert!(a.on(Event::SelfDegraded { at_ms: 100 }).is_empty());
        assert_eq!(a.role(), Role::HandingOver);
        assert!(
            a.role().serves(),
            "keeps serving until the other core takes over"
        );
        let acts = b.on(Event::Heartbeat {
            at_ms: 150,
            role: Role::HandingOver,
        });
        assert!(matches!(&acts[0], StartServing { cause } if cause == "PLANNED_HANDOVER"));
        assert_eq!(acts[1], ClaimLease);
        // A releases once it sees B serving.
        let seen_serving = a.on(Event::Heartbeat {
            at_ms: 200,
            role: Role::Serving,
        });
        assert_eq!(seen_serving, vec![ReleaseLease]);
        assert_eq!(a.on(Event::LeaseReleased { at_ms: 220 }), vec![StopServing]);
        assert_eq!(
            b.on(Event::LeaseConfirmed { at_ms: 260 }),
            vec![AcceptWrites]
        );
        assert_eq!((a.role(), b.role()), (Role::Standby, Role::Active));
        // A, now standing by, hears B serving and stays put.
        for t in (300..5_000).step_by(100) {
            hb(&mut a, t);
            assert!(a.on(Event::Tick { at_ms: t + 50 }).is_empty());
        }
        assert_eq!(a.role(), Role::Standby);
    }

    #[test]
    fn a_degraded_core_with_no_other_core_running_stays_active() {
        let mut a = Failover::new(true, 0);
        assert!(a.on(Event::SelfDegraded { at_ms: 100 }).is_empty());
        assert_eq!(a.role(), Role::Active, "never heard the other core");
        a.on(Event::Heartbeat {
            at_ms: 1_000,
            role: Role::Standby,
        });
        assert!(a.on(Event::SelfDegraded { at_ms: 1_501 }).is_empty());
        assert_eq!(a.role(), Role::Active, "other core silent 501 ms");
        assert!(a.on(Event::SelfDegraded { at_ms: 1_500 }).is_empty());
        assert_eq!(a.role(), Role::HandingOver, "heard 500 ms ago: hand over");
    }

    #[test]
    fn handing_over_with_nobody_to_take_over_releases_after_1_s() {
        let mut a = Failover::new(true, 0);
        hb(&mut a, 100);
        a.on(Event::SelfDegraded { at_ms: 100 });
        assert!(a.on(Event::Tick { at_ms: 1_099 }).is_empty());
        assert_eq!(a.on(Event::Tick { at_ms: 1_100 }), vec![ReleaseLease]);
        assert!(
            a.on(Event::Tick { at_ms: 1_150 }).is_empty(),
            "released once"
        );
    }

    #[test]
    fn a_peer_that_is_only_standing_by_does_not_count_as_serving() {
        let mut b = Failover::new(false, 0);
        hb(&mut b, 0); // a serving peer once, then only standing-by heartbeats
        for t in (100..=500).step_by(100) {
            b.on(Event::Heartbeat {
                at_ms: t,
                role: Role::Standby,
            });
        }
        assert!(b.on(Event::Tick { at_ms: 500 }).is_empty());
        assert_eq!(
            b.on(Event::Tick { at_ms: 501 }).len(),
            2,
            "no core serving: take over"
        );
    }

    #[test]
    fn a_standby_that_never_hears_a_serving_core_takes_over_after_the_10_s_grace() {
        let mut f = Failover::new(false, 10_000);
        assert!(f.on(Event::Tick { at_ms: 20_000 }).is_empty());
        assert_eq!(f.on(Event::Tick { at_ms: 20_001 }).len(), 2);
    }

    #[test]
    fn seeing_the_other_core_hold_the_lease_ends_the_start_up_grace() {
        let mut f = Failover::new(false, 0);
        assert!(f.in_startup_grace(100));
        f.end_startup_grace(100);
        assert!(!f.in_startup_grace(100));
        assert!(f.on(Event::Tick { at_ms: 600 }).is_empty());
        assert_eq!(
            f.on(Event::Tick { at_ms: 601 }).len(),
            2,
            "lost 501 ms after"
        );
    }

    #[test]
    fn hearing_a_serving_core_ends_the_start_up_grace() {
        let mut f = Failover::new(false, 0);
        hb(&mut f, 200);
        assert!(f.on(Event::Tick { at_ms: 700 }).is_empty());
        assert_eq!(
            f.on(Event::Tick { at_ms: 701 }).len(),
            2,
            "normal 500 ms rule"
        );
    }

    #[test]
    fn an_approved_failback_hands_the_lease_to_the_restored_primary() {
        let mut b = Failover::new(true, 0);
        let mut a = Failover::new(false, 0);
        hb(&mut a, 0);
        assert!(b.on(Event::FailbackApproved { at_ms: 100 }).is_empty());
        assert!(b.failing_back() && b.role().serves() && !b.role().writes());
        let acts = a.on(Event::Heartbeat {
            at_ms: 150,
            role: Role::HandingOver,
        });
        assert!(matches!(&acts[0], StartServing { cause } if cause == "PLANNED_HANDOVER"));
        assert_eq!(
            b.on(Event::Heartbeat {
                at_ms: 200,
                role: Role::Serving
            }),
            vec![ReleaseLease]
        );
        assert_eq!(
            b.on(Event::LeaseReleased { at_ms: 220 }),
            vec![StopServing, FailbackComplete]
        );
        assert_eq!(
            a.on(Event::LeaseConfirmed { at_ms: 260 }),
            vec![AcceptWrites]
        );
        assert_eq!((a.role(), b.role()), (Role::Active, Role::Standby));
        assert!(!b.failing_back());
    }

    #[test]
    fn a_failback_the_primary_never_takes_aborts_and_the_core_stays_active() {
        let mut b = Failover::new(true, 0);
        b.on(Event::FailbackApproved { at_ms: 100 });
        // The primary is silent (lost again): called off after 1 s, as before.
        assert!(b.on(Event::Tick { at_ms: 1_099 }).is_empty());
        assert!(b.role().serves(), "never stops serving");
        assert_eq!(b.on(Event::Tick { at_ms: 1_100 }), vec![FailbackAborted]);
        assert_eq!(b.role(), Role::Active);
        assert!(b.role().writes(), "lease kept: writes again at once");
        assert!(
            b.on(Event::Tick { at_ms: 2_200 }).is_empty(),
            "aborted once"
        );
    }

    #[test]
    fn a_failback_to_a_running_but_slow_primary_waits_5_s() {
        let mut b = Failover::new(true, 0);
        b.on(Event::FailbackApproved { at_ms: 100 });
        for at in (100..=5_100).step_by(100) {
            b.on(Event::Heartbeat {
                at_ms: at,
                role: Role::Standby,
            });
            if at < 5_100 {
                assert!(b.on(Event::Tick { at_ms: at }).is_empty(), "{at} ms");
            }
        }
        assert_eq!(b.on(Event::Tick { at_ms: 5_100 }), vec![FailbackAborted]);
        assert_eq!(b.role(), Role::Active);
    }

    /// SP-7 (#467), the TC-4.3-08 flake (#466). The core handing back (B) gives up after
    /// HANDOVER_WAIT_MS because the restored primary (A) has not yet answered: A's loop was
    /// held up by a slow store call and its heartbeats queued. B goes back to ACTIVE. A then
    /// works through its queue, still meets the old HANDING_OVER beat, and starts serving
    /// (logging `core_failover_complete`) for a handover that was called off a second ago.
    /// A beat older than the silence limit must not start a takeover.
    #[test]
    fn sp7_a_stale_handing_over_beat_does_not_start_a_takeover() {
        let mut b = Failover::new(true, 0);
        b.on(Event::FailbackApproved { at_ms: 100 });
        // A is running (standing by, beating every 100 ms) but slow to take over.
        for at in (100..=5_100).step_by(100) {
            b.on(Event::Heartbeat {
                at_ms: at,
                role: Role::Standby,
            });
        }
        // A's answer never reaches B in time: B aborts and stays active.
        assert!(
            b.on(Event::Tick { at_ms: 1_100 }).is_empty(),
            "failback gets 5 s, not 1 s"
        );
        assert_eq!(
            b.on(Event::Tick { at_ms: 5_100 }),
            vec![Action::FailbackAborted]
        );
        assert_eq!(b.role(), Role::Active);

        // A, stalled since 150 ms, now reads its queue at 5_400 ms.
        let mut a = Failover::new(false, 0);
        a.end_startup_grace(0);
        let acts = a.on_beat_seen_at(150, Role::HandingOver, 5_400);
        assert!(
            acts.is_empty(),
            "a 5.25 s old HANDING_OVER beat started a takeover: {acts:?}"
        );
        assert_eq!(a.role(), Role::Standby);
        assert!(
            a.peer_alive(500),
            "a stale beat still says the other core was running"
        );
        // A fresh beat is acted on as before.
        let acts = a.on_beat_seen_at(5_380, Role::HandingOver, 5_400);
        assert!(matches!(&acts[0], Action::StartServing { cause } if cause == "PLANNED_HANDOVER"));
    }

    #[test]
    fn a_degraded_handover_still_releases_after_1_s() {
        let mut b = Failover::new(true, 0);
        hb(&mut b, 50);
        b.on(Event::SelfDegraded { at_ms: 100 });
        assert_eq!(b.on(Event::Tick { at_ms: 1_100 }), vec![ReleaseLease]);
    }

    #[test]
    fn failback_is_only_for_an_active_core() {
        let mut standby = Failover::new(false, 0);
        assert!(standby
            .on(Event::FailbackApproved { at_ms: 700 })
            .is_empty());
        assert_eq!(standby.role(), Role::Standby);
        assert!(!standby.failing_back());
    }

    #[test]
    fn losing_the_lease_mid_failback_clears_it() {
        let mut b = Failover::new(true, 0);
        b.on(Event::FailbackApproved { at_ms: 100 });
        assert_eq!(
            b.on(Event::LeaseHeldByOther { at_ms: 300 }),
            vec![StopServing]
        );
        assert!(!b.failing_back());
        assert_eq!(b.role(), Role::Standby);
    }

    #[test]
    fn only_the_active_role_writes() {
        for (r, w, s) in [
            (Role::Standby, false, false),
            (Role::Serving, false, true),
            (Role::Active, true, true),
            (Role::HandingOver, false, true),
        ] {
            assert_eq!((r.writes(), r.serves()), (w, s), "{r:?}");
        }
    }
}
