//! Roles and attributes beyond operators (A-11, #379; FR-3.1 RBAC + ABAC).
//!
//! One rule, written once, for every action a person or a service can take on a site:
//!
//! ```text
//!  identity (from a card or service certificate the CA signed)
//!    principal · role (certificate OU) · site (certificate L)
//!        │
//!        ▼
//!  authorize(identity, action, target site)
//!    1. the action is one this system knows          else ACTION_UNKNOWN
//!    2. the role is one this system knows            else ROLE_UNKNOWN
//!    3. the role (or service) holds that action      else ROLE_NOT_PERMITTED / SERVICE_NOT_BUILT_FOR_ACTION
//!    4. the identity has a site                      else SITE_MISSING
//!    5. the place acting has a site                  else TARGET_SITE_UNSET
//!    6. they are the same site                       else SITE_MISMATCH
//!        │
//!        ▼
//!  ALLOW, or DENY with the reason, and a security.audit.v1 event either way
//! ```
//!
//! Product Owner decision Q4 (2026-12-02): operators and supervisors control only their own
//! site's tracks; engineers push configuration but never override tracks; services hold only
//! the actions they are built for.
//!
//! **Default deny.** Nothing is granted unless [`role_grants`] or [`SERVICES`] names it. An
//! unknown role, an unknown action, an unknown service, an identity with no site, or a site
//! that does not match gets nothing. There is no wildcard role, no wildcard site and no
//! "admin" that skips the check.
//!
//! This module decides **what** an identity may do. **Whether** it may act right now (signed
//! in, connected, token in date, the two-person rule while isolated, the security log writable)
//! stays where it is (A-3, A-5a, A-9b): both must say yes.
//!
//! HZ-3 (#381) builds on this: every decision names its [`Action`], and
//! [`Action::class`] says whether it is track control or a configuration push, so an insider's
//! bulk overrides or pushes can be counted from the audit events without parsing strings.

use std::time::SystemTime;

use serde_json::Value;

use crate::access::{audit_event, Decision, LoginRequest};

/// A role, as the certificate's organisational unit (OU) names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Operator,
    Supervisor,
    Engineer,
    /// An automated service. The role alone grants nothing; the service's own entry in
    /// [`SERVICES`] does.
    Service,
}

impl Role {
    /// Every role, in the order the matrix is shown.
    pub const ALL: [Role; 4] = [
        Role::Operator,
        Role::Supervisor,
        Role::Engineer,
        Role::Service,
    ];

    /// The certificate OU for this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Supervisor => "supervisor",
            Role::Engineer => "engineer",
            Role::Service => "service",
        }
    }

    /// Exact match only: `Supervisor`, `admin` or a core-side name such as
    /// `ATC_SHIFT_SUPERVISOR` are not roles here.
    pub fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

/// What kind of action it is (for HZ-3's thresholds and for the matrix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Changes what the site's tracks show or do.
    TrackControl,
    /// Changes the site's configuration.
    ConfigPush,
    /// Something only an automated service does.
    ServiceTask,
}

/// Every action the access rule knows. Anything else is refused as `ACTION_UNKNOWN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    TrackOverride,
    TrackReclassify,
    EngagementHold,
    AlertAck,
    ConfigPush,
    VipTakeover,
    SensorRehome,
    TelemetryReplay,
    HealthReport,
}

impl Action {
    /// Every action, in the order the matrix is shown.
    pub const ALL: [Action; 9] = [
        Action::TrackOverride,
        Action::TrackReclassify,
        Action::EngagementHold,
        Action::AlertAck,
        Action::ConfigPush,
        Action::VipTakeover,
        Action::SensorRehome,
        Action::TelemetryReplay,
        Action::HealthReport,
    ];

    /// The name used in `security.audit.v1` `action` (blueprint 3.3).
    pub fn as_str(self) -> &'static str {
        match self {
            Action::TrackOverride => "TRACK_OVERRIDE",
            Action::TrackReclassify => "TRACK_RECLASSIFY",
            Action::EngagementHold => "ENGAGEMENT_HOLD",
            Action::AlertAck => "ALERT_ACK",
            Action::ConfigPush => "CONFIG_PUSH",
            Action::VipTakeover => "VIP_TAKEOVER",
            Action::SensorRehome => "SENSOR_REHOME",
            Action::TelemetryReplay => "TELEMETRY_REPLAY",
            Action::HealthReport => "HEALTH_REPORT",
        }
    }

    /// Exact match only.
    pub fn parse(s: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.as_str() == s)
    }

    pub fn class(self) -> ActionClass {
        match self {
            Action::TrackOverride
            | Action::TrackReclassify
            | Action::EngagementHold
            | Action::AlertAck => ActionClass::TrackControl,
            Action::ConfigPush => ActionClass::ConfigPush,
            Action::VipTakeover
            | Action::SensorRehome
            | Action::TelemetryReplay
            | Action::HealthReport => ActionClass::ServiceTask,
        }
    }
}

const TRACK_CONTROL: &[Action] = &[
    Action::TrackOverride,
    Action::TrackReclassify,
    Action::EngagementHold,
    Action::AlertAck,
];

/// What each person role holds (Q4). A service holds nothing through its role: see [`SERVICES`].
pub fn role_grants(role: Role) -> &'static [Action] {
    match role {
        Role::Operator | Role::Supervisor => TRACK_CONTROL,
        Role::Engineer => &[Action::ConfigPush],
        Role::Service => &[],
    }
}

/// The automated services this system is built with, by certificate common name (CN), and
/// the one thing each is built for. A service certificate with any other name holds nothing.
pub const SERVICES: &[(&str, &[Action])] = &[
    ("svc-edge-ha", &[Action::VipTakeover]),
    ("svc-rehome", &[Action::SensorRehome]),
    ("svc-replay", &[Action::TelemetryReplay]),
    ("svc-health", &[Action::HealthReport]),
];

/// Who is asking: read from a card or service certificate the CA signed (`nexus-signin`), or
/// from the token the core issued for it. Never from anything the requester typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub principal: String,
    /// The certificate OU, as given. Checked against [`Role`] here, not before.
    pub role: String,
    /// The certificate's site (its locality, `L`). `None`: the identity gets nothing.
    pub site: Option<String>,
}

/// Why an action was refused. Each is a `threat_indicators` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    ActionUnknown,
    RoleUnknown,
    RoleNotPermitted,
    ServiceNotBuiltForAction,
    SiteMissing,
    TargetSiteUnset,
    SiteMismatch,
}

impl Refusal {
    pub fn indicator(self) -> &'static str {
        match self {
            Refusal::ActionUnknown => "ACTION_UNKNOWN",
            Refusal::RoleUnknown => "ROLE_UNKNOWN",
            Refusal::RoleNotPermitted => "ROLE_NOT_PERMITTED",
            Refusal::ServiceNotBuiltForAction => "SERVICE_NOT_BUILT_FOR_ACTION",
            Refusal::SiteMissing => "SITE_MISSING",
            Refusal::TargetSiteUnset => "TARGET_SITE_UNSET",
            Refusal::SiteMismatch => "SITE_MISMATCH",
        }
    }
}

/// Whether `site` is a well-formed site name: 1–64 of `A–Z a–z 0–9 - _`, as the signed site
/// configurations name them (e.g. `EDGE-US-SW-04`). Anything else is not a site.
pub fn valid_site(site: &str) -> bool {
    !site.is_empty()
        && site.len() <= 64
        && site
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `identity`'s role (or, for a service, its own entry) holds `action`, ignoring site.
fn holds(identity: &Identity, role: Role, action: Action) -> Result<(), Refusal> {
    match role {
        Role::Service => SERVICES
            .iter()
            .find(|(name, _)| *name == identity.principal)
            .filter(|(_, built)| built.contains(&action))
            .map(|_| ())
            .ok_or(Refusal::ServiceNotBuiltForAction),
        r if role_grants(r).contains(&action) => Ok(()),
        _ => Err(Refusal::RoleNotPermitted),
    }
}

/// The access rule. `target_site`: the site where the action would take effect (the edge's
/// own site). Returns the action on success; any doubt is a refusal.
pub fn authorize(
    identity: &Identity,
    action: &str,
    target_site: Option<&str>,
) -> Result<Action, Refusal> {
    let action = Action::parse(action).ok_or(Refusal::ActionUnknown)?;
    let role = Role::parse(&identity.role).ok_or(Refusal::RoleUnknown)?;
    holds(identity, role, action)?;
    let own = identity
        .site
        .as_deref()
        .filter(|s| valid_site(s))
        .ok_or(Refusal::SiteMissing)?;
    let target = target_site
        .filter(|s| valid_site(s))
        .ok_or(Refusal::TargetSiteUnset)?;
    if own != target {
        return Err(Refusal::SiteMismatch);
    }
    Ok(action)
}

/// [`authorize`] with its `security.audit.v1` event, allowed or refused. `actor` supplies the
/// device and source address for the event; its principal and role are the identity's.
pub fn decide(
    identity: &Identity,
    actor: &LoginRequest,
    action: &str,
    resource: &str,
    target_site: Option<&str>,
    now: SystemTime,
) -> (Result<Action, Refusal>, Value) {
    let result = authorize(identity, action, target_site);
    let actor = LoginRequest {
        principal: identity.principal.clone(),
        role: identity.role.clone(),
        ..actor.clone()
    };
    let (decision, inds, response): (Decision, Vec<&str>, &str) = match result {
        Ok(_) => (Decision::Allow, vec![], "NONE"),
        Err(r) => (Decision::Deny, vec![r.indicator()], "ACTION_REFUSED"),
    };
    let ev = audit_event(&actor, action, resource, decision, &inds, response, now);
    (result, ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "EDGE-US-SW-04";
    const OTHER: &str = "EDGE-US-SE-02";

    fn who(principal: &str, role: &str, site: Option<&str>) -> Identity {
        Identity {
            principal: principal.into(),
            role: role.into(),
            site: site.map(str::to_string),
        }
    }

    /// The full matrix, at the identity's own site. A row per identity, a column per action.
    /// This is the table in the A-11 PR; changing a grant means changing this test.
    #[test]
    fn the_whole_matrix_at_the_own_site() {
        let rows: [(&str, &str, &str); 8] = [
            ("op.alvarez", "operator", "AAAA....."),
            ("sup.okafor", "supervisor", "AAAA....."),
            ("eng.ito", "engineer", "....A...."),
            ("svc-edge-ha", "service", ".....A..."),
            ("svc-rehome", "service", "......A.."),
            ("svc-replay", "service", ".......A."),
            ("svc-health", "service", "........A"),
            ("svc-unknown", "service", "........."),
        ];
        for (principal, role, expect) in rows {
            let got: String = Action::ALL
                .iter()
                .map(|a| {
                    match authorize(&who(principal, role, Some(SITE)), a.as_str(), Some(SITE)) {
                        Ok(_) => 'A',
                        Err(_) => '.',
                    }
                })
                .collect();
            assert_eq!(got, expect, "{principal} ({role})");
        }
    }

    #[test]
    fn at_another_site_or_with_no_site_nobody_gets_anything() {
        for role in Role::ALL {
            for (principal, _) in SERVICES.iter().copied().chain([("p", &[][..])]) {
                for a in Action::ALL {
                    let id = who(principal, role.as_str(), Some(SITE));
                    let r = authorize(&id, a.as_str(), Some(OTHER));
                    assert!(r.is_err(), "{principal} {role:?} {a:?} at another site");
                    let id = who(principal, role.as_str(), None);
                    assert!(authorize(&id, a.as_str(), Some(SITE)).is_err());
                    let id = who(principal, role.as_str(), Some(SITE));
                    assert!(authorize(&id, a.as_str(), None).is_err());
                }
            }
        }
    }

    #[test]
    fn each_refusal_names_its_reason() {
        let op = who("op.alvarez", "operator", Some(SITE));
        let cases = [
            (
                op.clone(),
                "FORMAT_DISK",
                Some(SITE),
                Refusal::ActionUnknown,
            ),
            (
                op.clone(),
                "track_override",
                Some(SITE),
                Refusal::ActionUnknown,
            ),
            (
                who("x", "admin", Some(SITE)),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::RoleUnknown,
            ),
            (
                who("x", "Operator", Some(SITE)),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::RoleUnknown,
            ),
            (
                who("x", "ATC_SHIFT_SUPERVISOR", Some(SITE)),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::RoleUnknown,
            ),
            (
                op.clone(),
                "CONFIG_PUSH",
                Some(SITE),
                Refusal::RoleNotPermitted,
            ),
            (
                who("eng.ito", "engineer", Some(SITE)),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::RoleNotPermitted,
            ),
            (
                who("svc-edge-ha", "service", Some(SITE)),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::ServiceNotBuiltForAction,
            ),
            (
                who("svc-edge-ha", "service", Some(SITE)),
                "CONFIG_PUSH",
                Some(SITE),
                Refusal::ServiceNotBuiltForAction,
            ),
            (
                who("op", "operator", None),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::SiteMissing,
            ),
            (
                who("op", "operator", Some("")),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::SiteMissing,
            ),
            (
                who("op", "operator", Some("EDGE A")),
                "TRACK_OVERRIDE",
                Some(SITE),
                Refusal::SiteMissing,
            ),
            (op.clone(), "TRACK_OVERRIDE", None, Refusal::TargetSiteUnset),
            (
                op.clone(),
                "TRACK_OVERRIDE",
                Some("*"),
                Refusal::TargetSiteUnset,
            ),
            (
                op.clone(),
                "TRACK_OVERRIDE",
                Some(OTHER),
                Refusal::SiteMismatch,
            ),
            (
                op.clone(),
                "TRACK_OVERRIDE",
                Some("edge-us-sw-04"),
                Refusal::SiteMismatch,
            ),
        ];
        for (id, action, target, want) in cases {
            assert_eq!(authorize(&id, action, target), Err(want), "{id:?} {action}");
        }
    }

    #[test]
    fn a_service_is_known_by_its_certificate_name_not_its_role_alone() {
        // A person's card with OU "service" and some other name holds nothing.
        let id = who("op.alvarez", "service", Some(SITE));
        for a in Action::ALL {
            assert_eq!(
                authorize(&id, a.as_str(), Some(SITE)),
                Err(Refusal::ServiceNotBuiltForAction)
            );
        }
        // A service name on a person's role holds only that role's grants.
        let id = who("svc-edge-ha", "operator", Some(SITE));
        assert!(authorize(&id, "VIP_TAKEOVER", Some(SITE)).is_err());
    }

    #[test]
    fn every_decision_is_audited_allowed_or_refused() {
        let actor = LoginRequest {
            principal: "ignored".into(),
            role: "ignored".into(),
            local: true,
            device_fingerprint: "console-01".into(),
            source_ip: "10.0.0.5".into(),
        };
        let now = SystemTime::now();
        let eng = who("eng.ito", "engineer", Some(SITE));
        let (r, ev) = decide(
            &eng,
            &actor,
            "TRACK_OVERRIDE",
            "edge/x/control",
            Some(SITE),
            now,
        );
        assert_eq!(r, Err(Refusal::RoleNotPermitted));
        assert_eq!(ev["decision"], "DENY");
        assert_eq!(ev["action"], "TRACK_OVERRIDE");
        assert_eq!(ev["actor"]["principal_id"], "eng.ito");
        assert_eq!(ev["actor"]["role"], "engineer");
        assert_eq!(ev["actor"]["device_fingerprint"], "console-01");
        assert_eq!(
            ev["threat_indicators"],
            serde_json::json!(["ROLE_NOT_PERMITTED"])
        );
        assert_eq!(ev["automated_response_taken"], "ACTION_REFUSED");
        let (r, ev) = decide(
            &eng,
            &actor,
            "CONFIG_PUSH",
            "edge/x/control",
            Some(SITE),
            now,
        );
        assert_eq!(r, Ok(Action::ConfigPush));
        assert_eq!(ev["decision"], "ALLOW");
    }

    #[test]
    fn classes_for_hz3() {
        assert_eq!(Action::TrackOverride.class(), ActionClass::TrackControl);
        assert_eq!(Action::ConfigPush.class(), ActionClass::ConfigPush);
        assert_eq!(Action::VipTakeover.class(), ActionClass::ServiceTask);
        for a in Action::ALL {
            assert_eq!(Action::parse(a.as_str()), Some(a));
        }
        for r in Role::ALL {
            assert_eq!(Role::parse(r.as_str()), Some(r));
        }
    }
}
