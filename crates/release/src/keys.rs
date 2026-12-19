//! Release keys after the ceremony: rotation, expiry warnings, and the Product Owner's approval
//! for raising the floor (RL-7, #481; SP-6 Q7; ADR-008 ceremony, ADR-019 warning ladder).
//!
//! ```text
//!  KEY CEREMONY (offline, two people, ADR-008)
//!   root key generated in an offline key store, never exported
//!   root signs key list v1 { officers' release keys, Product Owner's key, expires }
//!
//!  ROTATION                          held v3 ── new list v4 (root-signed) ──► accepted, v4 held
//!                                    held v3 ── v5 or v3 or v2 ─────────────► refused
//!  EXPIRY (keys and manifests)       21 d ADVISORY · 14 d CAUTION · 7 d WARNING · 2 d WARNING P1
//!                                    expired: no new install; running software keeps running
//!  RAISING THE FLOOR                 floor above the one held, or no rollback_to
//!                                    ─► needs the Product Owner's signed approval of THIS manifest
//! ```
//!
//! The ladder's thresholds are ADR-019's, read from `nexus_cert_renewal::Policy::PRODUCTION`, so
//! certificates, release keys and manifests warn people on the same days.

use std::fmt;
use std::time::SystemTime;

use nexus_cert_renewal::{Policy, Tier, DAY_MS};
use nexus_revocation::{hex, open_wire, seal_wire};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{unix, KeyList, KeyListRefusal, Manifest, ReleaseSigner, Version};

/// Wire prefix of a Product Owner floor approval: `nadpo1.<hex body>.<hex sig>`.
pub const APPROVAL_PREFIX: &str = "nadpo1";
/// The approval body's `type`.
pub const APPROVAL_TYPE: &str = "nad-floor-approval-v1";

// ---- rotation -------------------------------------------------------------------------------

/// Why a rotated key list is refused (on top of every [`KeyList::open`] check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationRefusal {
    List(KeyListRefusal),
    /// The new list's version is not exactly one above the held one.
    NotNextVersion {
        held: u64,
        got: u64,
    },
}

impl fmt::Display for RotationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List(r) => write!(f, "{r}"),
            Self::NotNextVersion { held, got } => {
                write!(f, "KEY_LIST_NOT_NEXT_VERSION:held_{held}_got_{got}")
            }
        }
    }
}

impl KeyList {
    /// Replaces the held key list with a new one from the same root. The new list must be
    /// exactly the next version: an older or equal one is a replay, a skipped one means a list
    /// went missing, and both are refused. The held list is untouched on refusal.
    pub fn rotate(
        &self,
        new_wire: &[u8],
        root: &p256::ecdsa::VerifyingKey,
        now: SystemTime,
    ) -> Result<KeyList, RotationRefusal> {
        let next = KeyList::open(new_wire, root, now).map_err(RotationRefusal::List)?;
        if next.version != self.version + 1 {
            return Err(RotationRefusal::NotNextVersion {
                held: self.version,
                got: next.version,
            });
        }
        Ok(next)
    }
}

// ---- expiry warnings (ADR-019 ladder) -------------------------------------------------------

/// What is about to expire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expiring {
    /// The root-signed key list: every release key in it expires with it.
    KeyList { version: u64 },
    /// A signed release manifest: no new install after it expires.
    Manifest { version: Version },
}

/// One warning on the ADR-019 ladder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryWarning {
    pub what: Expiring,
    pub tier: Tier,
    /// The last two days: WARNING with a P1 incident.
    pub p1: bool,
    /// Whole days left, rounded down; 0 on the last day.
    pub days_left: u64,
    pub expires: u64,
}

impl ExpiryWarning {
    /// The C-3 alert text for operators and release officers.
    pub fn message(&self) -> String {
        let what = match &self.what {
            Expiring::KeyList { version } => format!("Release key list v{version}"),
            Expiring::Manifest { version } => format!("Release {version} manifest"),
        };
        let then = match &self.what {
            Expiring::KeyList { .. } => "no release can be verified after that; rotate the keys",
            Expiring::Manifest { .. } => {
                "new installs stop after that (running software keeps running); re-sign or release again"
            }
        };
        format!(
            "{}{}: {what} expires in {} day(s) ({}); {then}",
            self.tier.as_str(),
            if self.p1 { " P1" } else { "" },
            self.days_left,
            crate::format_utc(self.expires)
        )
    }
}

/// The ladder step for something expiring at `expires` (Unix seconds), or `None` when more than
/// 21 days are left or it has already expired (expired is a refusal, not a warning).
pub fn ladder(expires: u64, now: SystemTime) -> Option<(Tier, bool, u64)> {
    let p = Policy::PRODUCTION;
    let now_s = unix(now);
    if now_s >= expires {
        return None;
    }
    let left_ms = (expires - now_s) * 1000;
    let days = left_ms / DAY_MS;
    let step = if left_ms <= p.p1_left_ms {
        (Tier::Warning, true)
    } else if left_ms <= p.warning_left_ms {
        (Tier::Warning, false)
    } else if left_ms <= p.caution_left_ms {
        (Tier::Caution, false)
    } else if left_ms <= p.advisory_left_ms {
        (Tier::Advisory, false)
    } else {
        return None;
    };
    Some((step.0, step.1, days))
}

/// Every warning due now for the held key list and the manifests held, most urgent first.
pub fn expiry_warnings(
    keys: &KeyList,
    manifests: &[&Manifest],
    now: SystemTime,
) -> Vec<ExpiryWarning> {
    let mut out = Vec::new();
    let mut push = |what: Expiring, expires: u64| {
        if let Some((tier, p1, days_left)) = ladder(expires, now) {
            out.push(ExpiryWarning {
                what,
                tier,
                p1,
                days_left,
                expires,
            });
        }
    };
    push(
        Expiring::KeyList {
            version: keys.version,
        },
        keys.expires,
    );
    for m in manifests {
        push(Expiring::Manifest { version: m.version }, m.expires);
    }
    out.sort_by(|a, b| {
        (b.tier, b.p1)
            .cmp(&(a.tier, a.p1))
            .then(a.expires.cmp(&b.expires))
    });
    out
}

// ---- raising the floor needs the Product Owner (Q7) -----------------------------------------

/// Whether installing `m` over a site whose floor is `held_floor` raises the floor: a floor
/// above the one held, or a release with no rollback at all.
pub fn raises_floor(m: &Manifest, held_floor: Version) -> bool {
    m.floor > held_floor || m.rollback_to.is_none()
}

/// SHA-256 of the manifest's canonical bytes, lowercase hex: what the approval names.
pub fn manifest_digest(m: &Manifest) -> String {
    hex(&Sha256::digest(m.to_bytes()))
}

/// The bytes the Product Owner signs: this release, this floor, this exact manifest.
pub fn approval_body(m: &Manifest) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": APPROVAL_TYPE,
        "version": m.version.to_string(),
        "floor": m.floor.to_string(),
        "rollback_to": m.rollback_to.map(|r| r.to_string()),
        "manifest_sha256": manifest_digest(m),
    }))
    .expect("approval serialises")
}

/// The Product Owner approves raising the floor for this one release, in their key store.
pub fn approve_floor(signer: &dyn ReleaseSigner, m: &Manifest) -> Result<Vec<u8>, String> {
    let body = approval_body(m);
    Ok(seal_wire(APPROVAL_PREFIX, &body, &signer.sign(&body)?))
}

/// Why a release that raises the floor is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorRefusal {
    /// The release raises the floor and no approval came with it.
    ApprovalMissing,
    /// The key list names no Product Owner, so nobody can approve.
    NoProductOwnerKey,
    /// The approval is not signed by the Product Owner's key in the list.
    ApprovalNotFromProductOwner,
    /// The approval is for another release, floor or manifest.
    ApprovalForAnotherRelease,
}

impl FloorRefusal {
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::ApprovalMissing => "FLOOR_RAISE_NOT_APPROVED",
            Self::NoProductOwnerKey => "FLOOR_RAISE_NO_PO_KEY",
            Self::ApprovalNotFromProductOwner => "FLOOR_APPROVAL_NOT_FROM_PO",
            Self::ApprovalForAnotherRelease => "FLOOR_APPROVAL_FOR_ANOTHER_RELEASE",
        }
    }
}

impl fmt::Display for FloorRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.indicator())
    }
}

/// Checks the floor rule. A release that does not raise the floor needs nothing more; one that
/// does needs the Product Owner's approval of exactly this manifest. An approval for one release
/// never carries over to another.
pub fn check_floor(
    m: &Manifest,
    held_floor: Version,
    approval: Option<&[u8]>,
    keys: &KeyList,
) -> Result<(), FloorRefusal> {
    if !raises_floor(m, held_floor) {
        return Ok(());
    }
    let wire = approval.ok_or(FloorRefusal::ApprovalMissing)?;
    let po = keys
        .product_owner
        .as_ref()
        .ok_or(FloorRefusal::NoProductOwnerKey)?;
    let body = open_wire(wire, APPROVAL_PREFIX, &po.key)
        .map_err(|_| FloorRefusal::ApprovalNotFromProductOwner)?;
    let got: Value =
        serde_json::from_slice(&body).map_err(|_| FloorRefusal::ApprovalForAnotherRelease)?;
    let want: Value = serde_json::from_slice(&approval_body(m)).expect("own body is JSON");
    if got != want {
        return Err(FloorRefusal::ApprovalForAnotherRelease);
    }
    Ok(())
}
