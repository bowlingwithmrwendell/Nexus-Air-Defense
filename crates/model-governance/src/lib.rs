//! G-5 (#56): no automated failover decision is a black box.
//!
//! Every ML model in Nexus (trajectory prediction FR-2.1, health forecasting FR-2.2) has a
//! **model card**, lives in a **registry** where a new version needs a named human's approval and
//! can be rolled back in one step, and every prediction that can lead to failover is **logged
//! with its inputs and score** and **explained in plain language** (blueprint 4.3, the
//! sustained-evaluation rule).
//!
//! ```text
//!  ModelCard ─► Registry::propose ─► PENDING ─► approve (a person, not the proposer) ─► APPROVED
//!                                                  activate ─► ACTIVE ◄── rollback: one step back
//!  every step ─► security.audit.v1
//!
//!  score from the ACTIVE version ─► FailoverGate::evaluate ─► logged: model, version, inputs, score
//!     > 0.85 for 3 evaluations over ≥ 30 s, corroborated ─► RECOMMEND FAILOVER (+ explanation)
//!     > 0.85 sustained, not corroborated ─────────────────► CAUTION "Fail over now" (+ explanation)
//!     otherwise ──────────────────────────────────────────► no action (still logged)
//! ```
//!
//! No model exists yet (SP-3 chooses the approach); this crate is the gate every model passes.
//! AI governance (G-1) still holds: no AI service runs in the product; these are the product's
//! own models, governed like any other safety-relevant component.

pub mod gate;
pub mod registry;

pub use gate::{Evaluation, FailoverGate, GateDecision, Rule};
pub use registry::{ModelCard, ModelVersion, Registry, RegistryError, Stage};
