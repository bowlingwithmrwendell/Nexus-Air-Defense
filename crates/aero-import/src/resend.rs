//! WIRE-2 (#307; FR-1.4): the core resends the held aerodrome bundle until **each** edge confirms
//! it holds it, with a limit and backoff. An edge that never confirms is reported by name.
//!
//! ```text
//!  core: Resend::new(bundle, edges)            edge: AeroGuard::apply(bundle)
//!    due(now) ─► send to the edges listed ═══bus═══►  holds this bundle? ─► confirmation(bundle)
//!        1 s, 2 s, 4 s … up to 60 s apart             (also when it already held it: a resend
//!        at most 8 sends per edge                      must still be confirmed)
//!    confirm(edge, digest) ◄══ security.aero.ack.<edge> ══ {edge_node_id, bundle_sha256}
//!    after the last send, no confirmation ─► Caution naming the edge (once)
//! ```
//!
//! Never silent: an edge is either confirmed or reported. A confirmation for another bundle,
//! from an edge not on the list, or on another edge's subject changes nothing and is refused.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::bundle_digest;

/// Subject an edge confirms on: `security.aero.ack.<edge>`.
pub fn ack_subject(edge: &str) -> String {
    format!("security.aero.ack.{edge}")
}

/// The confirmation an edge sends for the bundle it holds.
pub fn confirmation(edge: &str, held_wire: &[u8]) -> Vec<u8> {
    json!({"edge_node_id": edge, "bundle_sha256": bundle_digest(held_wire)})
        .to_string()
        .into_bytes()
}

/// How often and how many times the core sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Wait after the first send before the second.
    pub first_retry_ms: u64,
    /// The wait doubles after each send, up to this.
    pub max_retry_ms: u64,
    /// Sends per edge, the first included. After the last one, a missing confirmation is reported.
    pub max_sends: u32,
}

impl Policy {
    /// 1 s, 2 s, 4 s … 60 s; 8 sends, about 2 minutes in all.
    pub const DEFAULT: Policy = Policy {
        first_retry_ms: 1_000,
        max_retry_ms: 60_000,
        max_sends: 8,
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeState {
    /// `sends` so far; the next is due at `next_ms` (or, after the last send, the report is).
    Waiting {
        sends: u32,
        next_ms: u64,
    },
    Confirmed {
        at_ms: u64,
        sends: u32,
    },
    /// Never confirmed after every send: reported by name.
    NotConfirmed {
        sends: u32,
    },
}

/// Why a confirmation was not counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckRefusal {
    Malformed,
    UnknownEdge,
    /// The message names another edge than the subject it came on.
    SubjectMismatch,
    /// It confirms another bundle (an older one, say), not the one being sent.
    OtherBundle,
}

impl AckRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            AckRefusal::Malformed => "AERO_ACK_MALFORMED",
            AckRefusal::UnknownEdge => "AERO_ACK_UNKNOWN_EDGE",
            AckRefusal::SubjectMismatch => "AERO_ACK_SUBJECT_MISMATCH",
            AckRefusal::OtherBundle => "AERO_ACK_OTHER_BUNDLE",
        }
    }
}

/// One bundle being delivered to a set of edges.
#[derive(Debug, Clone)]
pub struct Resend {
    digest: String,
    cycle: String,
    policy: Policy,
    edges: BTreeMap<String, EdgeState>,
    reported: Vec<String>,
}

impl Resend {
    /// Every edge's first send is due now.
    pub fn new(wire: &[u8], cycle: &str, edges: &[String], now_ms: u64, policy: Policy) -> Self {
        Self {
            digest: bundle_digest(wire),
            cycle: cycle.into(),
            policy,
            edges: edges
                .iter()
                .map(|e| {
                    (
                        e.clone(),
                        EdgeState::Waiting {
                            sends: 0,
                            next_ms: now_ms,
                        },
                    )
                })
                .collect(),
            reported: Vec::new(),
        }
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn state(&self, edge: &str) -> Option<&EdgeState> {
        self.edges.get(edge)
    }

    /// The edges to send to now. Each one's send is counted and its next one scheduled
    /// (doubling, capped). An edge that has had every send and still not confirmed is moved to
    /// `NotConfirmed` here, once its last wait is over.
    pub fn due(&mut self, now_ms: u64) -> Vec<String> {
        let p = self.policy;
        let mut out = Vec::new();
        for (edge, st) in self.edges.iter_mut() {
            if let EdgeState::Waiting { sends, next_ms } = *st {
                if now_ms < next_ms {
                    continue;
                }
                if sends >= p.max_sends {
                    *st = EdgeState::NotConfirmed { sends };
                    continue;
                }
                let wait = p
                    .first_retry_ms
                    .saturating_mul(1u64 << sends.min(32))
                    .min(p.max_retry_ms);
                *st = EdgeState::Waiting {
                    sends: sends + 1,
                    next_ms: now_ms + wait,
                };
                out.push(edge.clone());
            }
        }
        out
    }

    /// A confirmation as it came off `subject`.
    pub fn confirm(
        &mut self,
        subject: &str,
        msg: &[u8],
        now_ms: u64,
    ) -> Result<String, AckRefusal> {
        let v: Value = serde_json::from_slice(msg).map_err(|_| AckRefusal::Malformed)?;
        let edge = v
            .get("edge_node_id")
            .and_then(Value::as_str)
            .ok_or(AckRefusal::Malformed)?;
        let digest = v
            .get("bundle_sha256")
            .and_then(Value::as_str)
            .ok_or(AckRefusal::Malformed)?;
        if subject != ack_subject(edge) {
            return Err(AckRefusal::SubjectMismatch);
        }
        let st = self.edges.get_mut(edge).ok_or(AckRefusal::UnknownEdge)?;
        if digest != self.digest {
            return Err(AckRefusal::OtherBundle);
        }
        let sends = match *st {
            EdgeState::Waiting { sends, .. } | EdgeState::NotConfirmed { sends } => sends,
            EdgeState::Confirmed { .. } => return Ok(edge.to_string()),
        };
        *st = EdgeState::Confirmed {
            at_ms: now_ms,
            sends,
        };
        Ok(edge.to_string())
    }

    /// One Caution per edge that was never confirmed, the first time it is asked for; then
    /// nothing more for that edge (a late confirmation still counts and clears it in `status`).
    pub fn cautions(&mut self) -> Vec<Value> {
        let mut out = Vec::new();
        for (edge, st) in &self.edges {
            if let EdgeState::NotConfirmed { sends } = st {
                if !self.reported.contains(edge) {
                    self.reported.push(edge.clone());
                    out.push(json!({
                        "kind": "alert", "level": "CAUTION", "edge_node_id": edge,
                        "message": format!(
                            "{edge} has not confirmed aerodrome data cycle {} after {sends} sends; \
                             it may be on old data", self.cycle),
                    }));
                }
            }
        }
        out
    }

    /// Every edge's state, for the record.
    pub fn status(&self) -> Value {
        let mut confirmed = Vec::new();
        let mut waiting = Vec::new();
        let mut not_confirmed = Vec::new();
        for (e, st) in &self.edges {
            match st {
                EdgeState::Confirmed { .. } => confirmed.push(e),
                EdgeState::Waiting { .. } => waiting.push(e),
                EdgeState::NotConfirmed { .. } => not_confirmed.push(e),
            }
        }
        json!({"bundle_sha256": self.digest, "cycle": self.cycle, "confirmed": confirmed,
               "waiting": waiting, "not_confirmed": not_confirmed})
    }

    /// True once every edge is confirmed or reported.
    pub fn settled(&self) -> bool {
        self.edges
            .values()
            .all(|s| !matches!(s, EdgeState::Waiting { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edges() -> Vec<String> {
        vec!["EDGE-A".into(), "EDGE-B".into(), "EDGE-C".into()]
    }

    #[test]
    fn sends_back_off_doubling_to_the_cap_and_stop_at_the_limit() {
        let p = Policy {
            first_retry_ms: 1_000,
            max_retry_ms: 4_000,
            max_sends: 5,
        };
        let mut r = Resend::new(b"bundle", "2026-11-27", &["EDGE-A".into()], 0, p);
        let mut sent_at = Vec::new();
        for t in (0..=40_000).step_by(100) {
            if !r.due(t).is_empty() {
                sent_at.push(t);
            }
        }
        // 0, +1 s, +2 s, +4 s, +4 s (capped): five sends, then nothing more.
        assert_eq!(sent_at, vec![0, 1_000, 3_000, 7_000, 11_000]);
        assert_eq!(
            r.state("EDGE-A"),
            Some(&EdgeState::NotConfirmed { sends: 5 })
        );
        assert!(r.settled());
    }

    #[test]
    fn a_confirmed_edge_is_not_sent_again_and_others_are() {
        let mut r = Resend::new(b"bundle", "2026-11-27", &edges(), 0, Policy::DEFAULT);
        assert_eq!(r.due(0), edges());
        let ack = confirmation("EDGE-B", b"bundle");
        assert_eq!(
            r.confirm(&ack_subject("EDGE-B"), &ack, 500),
            Ok("EDGE-B".into())
        );
        assert_eq!(r.due(1_000), vec!["EDGE-A".to_string(), "EDGE-C".into()]);
        assert!(matches!(
            r.state("EDGE-B"),
            Some(EdgeState::Confirmed { sends: 1, .. })
        ));
    }

    #[test]
    fn an_edge_that_never_confirms_is_reported_by_name_once() {
        let p = Policy {
            first_retry_ms: 10,
            max_retry_ms: 10,
            max_sends: 3,
        };
        let mut r = Resend::new(b"bundle", "2026-11-27", &edges(), 0, p);
        for e in ["EDGE-A", "EDGE-C"] {
            r.confirm(&ack_subject(e), &confirmation(e, b"bundle"), 1)
                .unwrap();
        }
        for t in 0..=100 {
            r.due(t);
        }
        let c = r.cautions();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0]["edge_node_id"], "EDGE-B");
        assert_eq!(c[0]["level"], "CAUTION");
        assert!(c[0]["message"].as_str().unwrap().contains("EDGE-B"));
        assert!(r.cautions().is_empty(), "reported once, not every check");
        assert_eq!(r.status()["not_confirmed"], json!(["EDGE-B"]));
        // A late confirmation still counts.
        r.confirm(
            &ack_subject("EDGE-B"),
            &confirmation("EDGE-B", b"bundle"),
            200,
        )
        .unwrap();
        assert_eq!(r.status()["not_confirmed"], json!([]));
    }

    #[test]
    fn wrong_confirmations_change_nothing() {
        let mut r = Resend::new(b"bundle", "2026-11-27", &edges(), 0, Policy::DEFAULT);
        let cases = [
            (
                ack_subject("EDGE-A"),
                b"not json".to_vec(),
                AckRefusal::Malformed,
            ),
            (
                ack_subject("EDGE-Z"),
                confirmation("EDGE-Z", b"bundle"),
                AckRefusal::UnknownEdge,
            ),
            (
                ack_subject("EDGE-A"),
                confirmation("EDGE-B", b"bundle"),
                AckRefusal::SubjectMismatch,
            ),
            (
                ack_subject("EDGE-A"),
                confirmation("EDGE-A", b"older bundle"),
                AckRefusal::OtherBundle,
            ),
        ];
        for (subject, msg, want) in cases {
            assert_eq!(r.confirm(&subject, &msg, 1), Err(want));
        }
        assert_eq!(r.status()["confirmed"], json!([]));
        assert_eq!(r.due(0).len(), 3);
    }
}
