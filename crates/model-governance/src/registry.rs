//! Model cards and the versioned registry (G-5 task #318).

use std::time::SystemTime;

use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};

/// What every model must state before it can be proposed.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelCard {
    /// Stable name, e.g. `core-health-forecast`.
    pub model: String,
    /// Version of this model, e.g. `1.2.0`.
    pub version: String,
    /// What it is for, and which requirement (FR-2.1, FR-2.2).
    pub purpose: String,
    /// What it was trained on (synthetic only unless the Product Owner says otherwise, G-2 R-3).
    pub training_data: String,
    /// Where it must not be trusted: ranges, conditions, known failure modes.
    pub limits: String,
    /// The person accountable for it.
    pub owner: String,
    /// SHA-256 of the model artifact, so the approved bytes are the bytes that run.
    pub artifact_sha256: String,
    /// True when its output can lead to failover (then every prediction is logged, 4.3).
    pub can_trigger_failover: bool,
}

impl ModelCard {
    /// Every field filled in; the digest is 64 hex characters.
    pub fn check(&self) -> Result<(), RegistryError> {
        let fields = [
            ("model", &self.model),
            ("version", &self.version),
            ("purpose", &self.purpose),
            ("training_data", &self.training_data),
            ("limits", &self.limits),
            ("owner", &self.owner),
        ];
        for (name, v) in fields {
            if v.trim().is_empty() {
                return Err(RegistryError::CardIncomplete(name));
            }
        }
        let d = &self.artifact_sha256;
        if d.len() != 64 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RegistryError::CardIncomplete("artifact_sha256"));
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({"model": self.model, "version": self.version, "purpose": self.purpose,
               "training_data": self.training_data, "limits": self.limits, "owner": self.owner,
               "artifact_sha256": self.artifact_sha256,
               "can_trigger_failover": self.can_trigger_failover})
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Proposed, not yet approved: can never run.
    Pending,
    /// Approved by a named person; can be activated.
    Approved,
    /// The one version in use.
    Active,
    /// Approved once, no longer in use (a rollback target only if it is the previous active).
    Retired,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModelVersion {
    pub card: ModelCard,
    pub stage: Stage,
    pub proposed_by: String,
    pub approved_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    CardIncomplete(&'static str),
    VersionExists,
    NoSuchVersion,
    /// The approver is missing or is the person who proposed it.
    ApproverNotIndependent,
    /// Only an approved version can be activated.
    NotApproved,
    /// No previous active version to go back to.
    NothingToRollBackTo,
}

impl RegistryError {
    pub fn code(&self) -> &'static str {
        match self {
            RegistryError::CardIncomplete(_) => "MODEL_CARD_INCOMPLETE",
            RegistryError::VersionExists => "MODEL_VERSION_EXISTS",
            RegistryError::NoSuchVersion => "MODEL_VERSION_UNKNOWN",
            RegistryError::ApproverNotIndependent => "MODEL_APPROVER_NOT_INDEPENDENT",
            RegistryError::NotApproved => "MODEL_NOT_APPROVED",
            RegistryError::NothingToRollBackTo => "MODEL_NO_ROLLBACK_TARGET",
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::CardIncomplete(field) => write!(f, "{}: {field}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for RegistryError {}

/// The versions of one model. Every change, and every refusal, is audited.
#[derive(Debug, Clone)]
pub struct Registry {
    model: String,
    versions: Vec<ModelVersion>,
    /// Versions that were active, oldest first (the last one is the current active).
    history: Vec<String>,
}

fn actor(who: &str) -> LoginRequest {
    LoginRequest {
        principal: who.into(),
        role: "model governance".into(),
        local: true,
        device_fingerprint: "model-registry".into(),
        source_ip: "registry".into(),
    }
}

impl Registry {
    pub fn new(model: &str) -> Self {
        Self {
            model: model.into(),
            versions: Vec::new(),
            history: Vec::new(),
        }
    }

    pub fn version(&self, v: &str) -> Option<&ModelVersion> {
        self.versions.iter().find(|m| m.card.version == v)
    }

    /// The version in use, if any. Nothing runs that is not here.
    pub fn active(&self) -> Option<&ModelVersion> {
        self.versions.iter().find(|m| m.stage == Stage::Active)
    }

    fn audit(
        &self,
        who: &str,
        action: &str,
        version: &str,
        r: &Result<(), RegistryError>,
    ) -> Value {
        let resource = format!("model/{}/{version}", self.model);
        match r {
            Ok(()) => audit_event(
                &actor(who),
                action,
                &resource,
                Decision::Allow,
                &[],
                action,
                SystemTime::now(),
            ),
            Err(e) => audit_event(
                &actor(who),
                action,
                &resource,
                Decision::Deny,
                &[e.code()],
                "REFUSED",
                SystemTime::now(),
            ),
        }
    }

    /// A new version, with its card, waits for approval.
    pub fn propose(
        &mut self,
        card: ModelCard,
        by: &str,
        audit: &mut dyn FnMut(Value),
    ) -> Result<(), RegistryError> {
        let version = card.version.clone();
        let r = card.check().and_then(|()| {
            if card.model != self.model {
                Err(RegistryError::CardIncomplete("model"))
            } else if self.version(&card.version).is_some() {
                Err(RegistryError::VersionExists)
            } else {
                Ok(())
            }
        });
        if r.is_ok() {
            self.versions.push(ModelVersion {
                card,
                stage: Stage::Pending,
                proposed_by: by.into(),
                approved_by: None,
            });
        }
        audit(self.audit(by, "MODEL_PROPOSED", &version, &r));
        r
    }

    /// A named person approves; never the one who proposed it.
    pub fn approve(
        &mut self,
        version: &str,
        approver: &str,
        audit: &mut dyn FnMut(Value),
    ) -> Result<(), RegistryError> {
        let r = match self.versions.iter_mut().find(|m| m.card.version == version) {
            None => Err(RegistryError::NoSuchVersion),
            Some(m) if approver.trim().is_empty() || approver == m.proposed_by => {
                Err(RegistryError::ApproverNotIndependent)
            }
            Some(m) => {
                if m.stage == Stage::Pending {
                    m.stage = Stage::Approved;
                    m.approved_by = Some(approver.into());
                }
                Ok(())
            }
        };
        audit(self.audit(approver, "MODEL_APPROVED", version, &r));
        r
    }

    /// Puts an approved version in use; the one before it is retired (and is the rollback).
    pub fn activate(
        &mut self,
        version: &str,
        by: &str,
        audit: &mut dyn FnMut(Value),
    ) -> Result<(), RegistryError> {
        let r = match self.version(version).map(|m| m.stage) {
            None => Err(RegistryError::NoSuchVersion),
            Some(Stage::Pending) => Err(RegistryError::NotApproved),
            Some(Stage::Active) => Ok(()),
            Some(Stage::Approved | Stage::Retired) => {
                for m in self.versions.iter_mut() {
                    if m.stage == Stage::Active {
                        m.stage = Stage::Retired;
                    }
                    if m.card.version == version {
                        m.stage = Stage::Active;
                    }
                }
                self.history.push(version.into());
                Ok(())
            }
        };
        audit(self.audit(by, "MODEL_ACTIVATED", version, &r));
        r
    }

    /// One step back: the previously active version is in use again. Returns it.
    pub fn rollback(
        &mut self,
        by: &str,
        audit: &mut dyn FnMut(Value),
    ) -> Result<String, RegistryError> {
        let target =
            (self.history.len() >= 2).then(|| self.history[self.history.len() - 2].clone());
        let r = match &target {
            None => Err(RegistryError::NothingToRollBackTo),
            Some(prev) => {
                let current = self.history.pop().unwrap_or_default();
                for m in self.versions.iter_mut() {
                    if m.card.version == current {
                        m.stage = Stage::Retired;
                    }
                    if &m.card.version == prev {
                        m.stage = Stage::Active;
                    }
                }
                Ok(())
            }
        };
        let shown = target.clone().unwrap_or_else(|| "-".into());
        audit(self.audit(by, "MODEL_ROLLED_BACK", &shown, &r));
        r.map(|()| target.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn card(v: &str) -> ModelCard {
        ModelCard {
            model: "core-health-forecast".into(),
            version: v.into(),
            purpose: "FR-2.2: probability a regional core fails within 1 h".into(),
            training_data: "Synthetic health telemetry from the simulator (G-2 R-3)".into(),
            limits:
                "Not validated beyond 72 h without retraining; untrusted below 5 min of history"
                    .into(),
            owner: "ops.lead".into(),
            artifact_sha256: "ab".repeat(32),
            can_trigger_failover: true,
        }
    }

    fn quiet() -> impl FnMut(Value) {
        |_| {}
    }

    #[test]
    fn an_incomplete_card_cannot_be_proposed() {
        let mut r = Registry::new("core-health-forecast");
        for (field, mutate) in [
            (
                "purpose",
                Box::new(|c: &mut ModelCard| c.purpose.clear()) as Box<dyn Fn(&mut ModelCard)>,
            ),
            (
                "training_data",
                Box::new(|c: &mut ModelCard| c.training_data = " ".into()),
            ),
            ("limits", Box::new(|c: &mut ModelCard| c.limits.clear())),
            ("owner", Box::new(|c: &mut ModelCard| c.owner.clear())),
            ("version", Box::new(|c: &mut ModelCard| c.version.clear())),
            (
                "artifact_sha256",
                Box::new(|c: &mut ModelCard| c.artifact_sha256 = "zz".into()),
            ),
        ] {
            let mut c = card("1.0.0");
            mutate(&mut c);
            assert_eq!(
                r.propose(c, "dev.a", &mut quiet()),
                Err(RegistryError::CardIncomplete(field))
            );
        }
        assert!(r.version("1.0.0").is_none());
    }

    #[test]
    fn a_version_runs_only_after_a_different_person_approves_it() {
        let mut r = Registry::new("core-health-forecast");
        let mut audits = vec![];
        r.propose(card("1.0.0"), "dev.a", &mut |e| audits.push(e))
            .unwrap();
        assert_eq!(
            r.activate("1.0.0", "ops", &mut quiet()),
            Err(RegistryError::NotApproved)
        );
        assert_eq!(
            r.approve("1.0.0", "dev.a", &mut |e| audits.push(e)),
            Err(RegistryError::ApproverNotIndependent),
            "never the proposer"
        );
        assert_eq!(
            r.approve("1.0.0", "", &mut quiet()),
            Err(RegistryError::ApproverNotIndependent)
        );
        assert!(r.active().is_none());
        r.approve("1.0.0", "ops.lead", &mut |e| audits.push(e))
            .unwrap();
        r.activate("1.0.0", "ops.lead", &mut |e| audits.push(e))
            .unwrap();
        let a = r.active().unwrap();
        assert_eq!(
            (a.card.version.as_str(), a.approved_by.as_deref()),
            ("1.0.0", Some("ops.lead"))
        );
        let kinds: Vec<_> = audits
            .iter()
            .map(|e| {
                (
                    e["action"].as_str().unwrap(),
                    e["decision"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("MODEL_PROPOSED", "ALLOW"),
                ("MODEL_APPROVED", "DENY"),
                ("MODEL_APPROVED", "ALLOW"),
                ("MODEL_ACTIVATED", "ALLOW")
            ]
        );
    }

    #[test]
    fn one_step_rollback_restores_the_previous_version() {
        let mut r = Registry::new("core-health-forecast");
        for v in ["1.0.0", "1.1.0"] {
            r.propose(card(v), "dev.a", &mut quiet()).unwrap();
            r.approve(v, "ops.lead", &mut quiet()).unwrap();
        }
        assert_eq!(
            r.rollback("ops.lead", &mut quiet()),
            Err(RegistryError::NothingToRollBackTo)
        );
        r.activate("1.0.0", "ops.lead", &mut quiet()).unwrap();
        assert_eq!(
            r.rollback("ops.lead", &mut quiet()),
            Err(RegistryError::NothingToRollBackTo),
            "nothing before the first"
        );
        r.activate("1.1.0", "ops.lead", &mut quiet()).unwrap();
        assert_eq!(r.version("1.0.0").unwrap().stage, Stage::Retired);
        let mut audits = vec![];
        assert_eq!(
            r.rollback("ops.lead", &mut |e| audits.push(e)),
            Ok("1.0.0".into())
        );
        assert_eq!(r.active().unwrap().card.version, "1.0.0");
        assert_eq!(r.version("1.1.0").unwrap().stage, Stage::Retired);
        assert_eq!(audits[0]["action"], "MODEL_ROLLED_BACK");
        assert_eq!(audits[0]["resource"], "model/core-health-forecast/1.0.0");
        // A pending version is never what a rollback lands on.
        r.propose(card("2.0.0"), "dev.a", &mut quiet()).unwrap();
        assert_eq!(r.version("2.0.0").unwrap().stage, Stage::Pending);
    }

    #[test]
    fn a_version_cannot_be_proposed_twice() {
        let mut r = Registry::new("core-health-forecast");
        r.propose(card("1.0.0"), "dev.a", &mut quiet()).unwrap();
        assert_eq!(
            r.propose(card("1.0.0"), "dev.b", &mut quiet()),
            Err(RegistryError::VersionExists)
        );
        let mut other = card("1.0.1");
        other.model = "trajectory".into();
        assert!(
            r.propose(other, "dev.a", &mut quiet()).is_err(),
            "another model's card"
        );
    }
}
