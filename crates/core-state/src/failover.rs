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
}

#[derive(Debug, Clone)]
pub struct Failover {
    role: Role,
    last_heard_ms: Option<u64>,
    other_role: Option<Role>,
    started_ms: u64,
}

impl Failover {
    /// `active` true for the core that starts holding the lease (the primary).
    pub fn new(active: bool, now_ms: u64) -> Self {
        Self {
            role: if active { Role::Active } else { Role::Standby },
            last_heard_ms: None,
            other_role: None,
            started_ms: now_ms,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn on(&mut self, e: Event) -> Vec<Action> {
        use Action::*;
        match (self.role, e) {
            (_, Event::Heartbeat { at_ms, role }) => {
                self.last_heard_ms = Some(at_ms);
                self.other_role = Some(role);
                // The other core handing over to us: take over without waiting for silence.
                if self.role == Role::Standby && role == Role::HandingOver {
                    self.role = Role::Serving;
                    return vec![
                        StartServing {
                            cause: "PLANNED_HANDOVER".into(),
                        },
                        ClaimLease,
                    ];
                }
                vec![]
            }
            (Role::Standby, Event::Tick { at_ms }) => {
                let since = self.last_heard_ms.unwrap_or(self.started_ms);
                // Exactly 500 ms of silence is not yet "lost"; 501 ms is.
                if at_ms.saturating_sub(since) > HEARTBEAT_SILENCE_MS {
                    self.role = Role::Serving;
                    vec![
                        StartServing {
                            cause: format!("PRIMARY_SILENT {} ms", at_ms.saturating_sub(since)),
                        },
                        ClaimLease,
                    ]
                } else {
                    vec![]
                }
            }
            (Role::Serving, Event::LeaseConfirmed { .. }) => {
                self.role = Role::Active;
                vec![AcceptWrites]
            }
            (Role::Serving | Role::Active | Role::HandingOver, Event::LeaseHeldByOther { .. }) => {
                // The other core holds the lease (it was alive and active after all, or it
                // took over while this core was cut off): stop serving and writing at once.
                self.role = Role::Standby;
                self.last_heard_ms = None;
                vec![StopServing]
            }
            (Role::Active, Event::SelfDegraded { .. }) => {
                self.role = Role::HandingOver;
                vec![ReleaseLease]
            }
            (Role::HandingOver, Event::LeaseReleased { .. }) => {
                self.role = Role::Standby;
                self.last_heard_ms = None;
                vec![StopServing]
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
        f.on(Event::Tick { at_ms: 600 });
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
        assert_eq!(a.on(Event::SelfDegraded { at_ms: 100 }), vec![ReleaseLease]);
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
        assert_eq!(a.on(Event::LeaseReleased { at_ms: 200 }), vec![StopServing]);
        assert_eq!(
            b.on(Event::LeaseConfirmed { at_ms: 260 }),
            vec![AcceptWrites]
        );
        assert_eq!((a.role(), b.role()), (Role::Standby, Role::Active));
    }

    #[test]
    fn an_active_core_that_finds_the_lease_taken_stops_writing_at_once() {
        let mut f = Failover::new(true, 0);
        assert_eq!(
            f.on(Event::LeaseHeldByOther { at_ms: 900 }),
            vec![StopServing]
        );
        assert_eq!(f.role(), Role::Standby);
        assert!(!f.role().writes() && !f.role().serves());
    }

    #[test]
    fn a_standby_that_never_heard_the_primary_counts_from_its_start() {
        let mut f = Failover::new(false, 10_000);
        assert!(f.on(Event::Tick { at_ms: 10_500 }).is_empty());
        assert_eq!(f.on(Event::Tick { at_ms: 10_501 }).len(), 2);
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
