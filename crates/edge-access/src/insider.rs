//! HZ-3 (#381; FR-3.3, TC-G-16): an insider with valid credentials.
//!
//! ```text
//!  control() ALLOWs a track action by P ─► count it for P (A-11 action class TRACK_CONTROL,
//!                                           alert acknowledgments not counted)
//!        │  P's actions in the last `window_s` ≥ `track_overrides`
//!        ▼
//!  still ALLOWED (an operator may need it), but the audit record is flagged BULK_TRACK_OVERRIDE,
//!  and the first one of the burst raises a P1 to Security Operations and ATC Shift Supervisors
//!
//!  CONFIG_PUSH by someone whose role and site allow it
//!        ├─ with a co-sign (both cards, the co-signer a supervisor) ─► ALLOW, audited with both
//!        └─ without one ─► DENY CONFIG_PUSH_NOT_COSIGNED, flagged, P1 (the two-person rule holds)
//! ```
//!
//! Product Owner decision Q5 (2026-12-02): 5 track overrides in 10 minutes by one person, or
//! any configuration push without a co-sign, raises a P1. The two numbers are tunable only
//! through change control: a configuration signed with the node's configuration key
//! ([`Thresholds::from_signed_text`], verified by the caller). The co-sign itself is not
//! tunable: there is no setting that switches the two-person rule off.

use std::collections::{BTreeMap, VecDeque};

use nexus_security::authz::{Action, ActionClass};
use serde_json::Value;

/// Q5: track overrides by one person within the window that raise a P1.
pub const DEFAULT_TRACK_OVERRIDES: u32 = 5;
/// Q5: the window, 10 minutes.
pub const DEFAULT_WINDOW_S: u64 = 600;
/// Bounds a signed configuration may set. Outside them the configuration is refused (and the
/// node does not start): a threshold so high or a window so short that nothing is ever flagged
/// is not a tuning, it is switching the check off.
pub const TRACK_OVERRIDES_RANGE: (u32, u32) = (2, 20);
pub const WINDOW_S_RANGE: (u64, u64) = (60, 3_600);

/// The two numbers, and where they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thresholds {
    pub track_overrides: u32,
    pub window_s: u64,
    /// `DEFAULT_Q5`, or the signed configuration's `set_by` and `issued_utc`.
    pub source: String,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            track_overrides: DEFAULT_TRACK_OVERRIDES,
            window_s: DEFAULT_WINDOW_S,
            source: "DEFAULT_Q5".into(),
        }
    }
}

impl Thresholds {
    /// From the text of a configuration whose signature the caller has already verified with
    /// the node's configuration key (`nexus_node_mode::signed_text`): JSON with `node_id`,
    /// `insider_track_overrides`, `insider_window_s`, `set_by` and `issued_utc`. Anything
    /// missing, for another node or out of range is refused whole.
    pub fn from_signed_text(text: &str, node_id: &str) -> Result<Thresholds, String> {
        let c: Value = serde_json::from_str(text)
            .map_err(|e| format!("INSIDER_CONFIG_MALFORMED: not JSON: {e}"))?;
        let s = |k: &str| {
            c.get(k)
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| format!("INSIDER_CONFIG_MALFORMED: no {k}"))
        };
        let n = |k: &str| {
            c.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("INSIDER_CONFIG_MALFORMED: no {k}"))
        };
        let configured = s("node_id")?;
        if configured != node_id {
            return Err(format!(
                "INSIDER_CONFIG_OTHER_NODE: for {configured}, not {node_id}"
            ));
        }
        let overrides = n("insider_track_overrides")?;
        let window_s = n("insider_window_s")?;
        let (lo, hi) = TRACK_OVERRIDES_RANGE;
        if overrides < u64::from(lo) || overrides > u64::from(hi) {
            return Err(format!(
                "INSIDER_CONFIG_OUT_OF_RANGE: insider_track_overrides {overrides} (allowed {lo}-{hi})"
            ));
        }
        let (wlo, whi) = WINDOW_S_RANGE;
        if !(wlo..=whi).contains(&window_s) {
            return Err(format!(
                "INSIDER_CONFIG_OUT_OF_RANGE: insider_window_s {window_s} (allowed {wlo}-{whi})"
            ));
        }
        Ok(Thresholds {
            track_overrides: overrides as u32,
            window_s,
            source: format!("signed by {} ({})", s("set_by")?, s("issued_utc")?),
        })
    }
}

/// Whether an allowed action counts as a track override for the threshold: track control
/// (A-11 class), except acknowledging an alert, which means "seen" (C-3) and comes in storms.
pub fn counts_as_override(action: Action) -> bool {
    action.class() == ActionClass::TrackControl && action != Action::AlertAck
}

/// What one counted action did to the person's count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// Counted actions by this person within the window, this one included.
    pub in_window: u32,
    /// At or past the threshold: flag this action.
    pub flagged: bool,
    /// The first flagged action of this burst: raise the P1 (one per burst, not one per action).
    pub raise_p1: bool,
}

/// Per-person counts of allowed track overrides (milliseconds on any one clock).
#[derive(Debug, Clone, Default)]
pub struct InsiderWatch {
    thresholds: Thresholds,
    seen: BTreeMap<String, VecDeque<u64>>,
    /// People whose current burst has already raised its P1.
    raised: BTreeMap<String, bool>,
}

impl InsiderWatch {
    pub fn new(thresholds: Thresholds) -> Self {
        Self {
            thresholds,
            ..Self::default()
        }
    }

    pub fn thresholds(&self) -> &Thresholds {
        &self.thresholds
    }

    /// Counts one allowed track override by `principal` at `at_ms`.
    pub fn track_override(&mut self, principal: &str, at_ms: u64) -> Count {
        let window_ms = self.thresholds.window_s * 1_000;
        let q = self.seen.entry(principal.to_string()).or_default();
        // Strictly inside the window: an action exactly `window` ago no longer counts.
        while q
            .front()
            .is_some_and(|t| at_ms.saturating_sub(*t) >= window_ms)
        {
            q.pop_front();
        }
        q.push_back(at_ms);
        let in_window = q.len() as u32;
        let flagged = in_window >= self.thresholds.track_overrides;
        let raised = self.raised.entry(principal.to_string()).or_default();
        if !flagged {
            // Back under the threshold: the next burst raises its own P1.
            *raised = false;
        }
        let raise_p1 = flagged && !*raised;
        if raise_p1 {
            *raised = true;
        }
        Count {
            in_window,
            flagged,
            raise_p1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MIN: u64 = 60_000;

    #[test]
    fn five_overrides_in_ten_minutes_raise_one_p1() {
        let mut w = InsiderWatch::default();
        for k in 0..4 {
            let c = w.track_override("op.x", k * MIN);
            assert!(!c.flagged && !c.raise_p1, "override {}", k + 1);
        }
        let fifth = w.track_override("op.x", 4 * MIN);
        assert_eq!(
            fifth,
            Count {
                in_window: 5,
                flagged: true,
                raise_p1: true
            }
        );
        let sixth = w.track_override("op.x", 5 * MIN);
        assert!(
            sixth.flagged && !sixth.raise_p1,
            "flagged, but one P1 per burst"
        );
        // Another person is counted apart.
        assert!(!w.track_override("op.y", 5 * MIN).flagged);
    }

    #[test]
    fn spread_over_more_than_ten_minutes_is_not_bulk() {
        let mut w = InsiderWatch::default();
        // One every 2.5 minutes: at most 4 in any 10 minutes.
        for k in 0..20 {
            let c = w.track_override("op.x", k * 150_000);
            assert!(!c.flagged, "override {} ({} in window)", k + 1, c.in_window);
        }
    }

    #[test]
    fn the_window_is_ten_minutes_exactly() {
        let mut w = InsiderWatch::default();
        for k in 0..4 {
            w.track_override("op.x", k * 1_000);
        }
        // The first is exactly 10 minutes old: it no longer counts.
        assert!(!w.track_override("op.x", 10 * MIN).flagged);
        let mut w = InsiderWatch::default();
        for k in 0..4 {
            w.track_override("op.x", k * 1_000);
        }
        assert!(
            w.track_override("op.x", 10 * MIN - 1).flagged,
            "1 ms inside"
        );
    }

    #[test]
    fn a_new_burst_after_a_quiet_spell_raises_again() {
        let mut w = InsiderWatch::default();
        for k in 0..5 {
            w.track_override("op.x", k * 1_000);
        }
        // Quiet for 10 minutes, then another burst.
        let p1s = (0..5)
            .map(|k| w.track_override("op.x", 20 * MIN + k * 1_000).raise_p1)
            .filter(|r| *r)
            .count();
        assert_eq!(p1s, 1);
    }

    #[test]
    fn alert_acknowledgments_are_not_overrides() {
        assert!(counts_as_override(Action::TrackOverride));
        assert!(counts_as_override(Action::TrackReclassify));
        assert!(counts_as_override(Action::EngagementHold));
        assert!(!counts_as_override(Action::AlertAck));
        assert!(!counts_as_override(Action::ConfigPush));
        assert!(!counts_as_override(Action::VipTakeover));
    }

    fn text(o: Value) -> String {
        let mut c = json!({"node_id": "edge-a", "insider_track_overrides": 3,
                           "insider_window_s": 300, "set_by": "sec.lead",
                           "issued_utc": "2026-12-04T09:00:00Z"});
        for (k, v) in o.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c.to_string()
    }

    #[test]
    fn signed_thresholds_are_read_within_bounds_only() {
        let t = Thresholds::from_signed_text(&text(json!({})), "edge-a").unwrap();
        assert_eq!((t.track_overrides, t.window_s), (3, 300));
        assert_eq!(t.source, "signed by sec.lead (2026-12-04T09:00:00Z)");
        for (bad, code) in [
            (json!({"node_id": "edge-b"}), "INSIDER_CONFIG_OTHER_NODE"),
            (
                json!({"insider_track_overrides": 1}),
                "INSIDER_CONFIG_OUT_OF_RANGE",
            ),
            (
                json!({"insider_track_overrides": 21}),
                "INSIDER_CONFIG_OUT_OF_RANGE",
            ),
            (
                json!({"insider_window_s": 59}),
                "INSIDER_CONFIG_OUT_OF_RANGE",
            ),
            (
                json!({"insider_window_s": 3_601}),
                "INSIDER_CONFIG_OUT_OF_RANGE",
            ),
            (
                json!({"insider_track_overrides": null}),
                "INSIDER_CONFIG_MALFORMED",
            ),
            (
                json!({"insider_window_s": "600"}),
                "INSIDER_CONFIG_MALFORMED",
            ),
            (json!({"set_by": " "}), "INSIDER_CONFIG_MALFORMED"),
        ] {
            let e = Thresholds::from_signed_text(&text(bad.clone()), "edge-a").unwrap_err();
            assert!(e.starts_with(code), "{bad}: {e}");
        }
        assert!(Thresholds::from_signed_text("not json", "edge-a").is_err());
    }

    #[test]
    fn tuned_thresholds_apply() {
        let t = Thresholds::from_signed_text(&text(json!({})), "edge-a").unwrap();
        let mut w = InsiderWatch::new(t);
        assert!(!w.track_override("op.x", 0).flagged);
        assert!(!w.track_override("op.x", 1_000).flagged);
        assert!(w.track_override("op.x", 2_000).raise_p1, "3 in 5 minutes");
    }
}
