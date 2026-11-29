//! Signed, two-person import of aerodrome reference data at the core (R-2, #129; ADR-005, FR-1.4).
//!
//! ```text
//!  INTERNET SIDE (outside)                         AIR-GAPPED CORE
//!  nasr-bundle → aero.reference.v1 JSON            Importer::challenge() ── 32 bytes, single use, ≤ 60 s
//!  seal(): sign with the IMPORT KEY  ──media──►    import():
//!          in the key store (E-2)                   1. data officer's card + supervisor's card
//!          nadaero1.<hex bundle>.<hex sig>             (A-1a checks; two different people; roles)
//!                                                   2. both cards signed THIS bundle + challenge
//!                                                   3. bundle signature (A-6 wire check, import key)
//!                                                   4. contents: schema, counts, sorted unique LIDs
//!                                                   5. cycle newer than the one held (no rollback)
//!                                                   6. dates: 28-day cycle, not expired, not too early
//!                                                  ──► held; every decision → security.audit.v1
//! ```
//!
//! Anything that fails is refused, audited and changes nothing (fail closed). The core holds only
//! the import key's **public** half; the private half signs on the outside, in a key store.

pub mod edge;
/// WIRE-2 (#307): resend the bundle until each edge confirms it.
pub mod resend;

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_revocation::{hex, open_wire, seal_wire, ListRefusal};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_signin::{verify_card_proof, TrustStore};
use p256::ecdsa::VerifyingKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::{Date, Month};

/// The import public key from either form: a bare SEC1 point, or the key store's DER OCTET
/// STRING around an uncompressed point (`04 41 04 …`, 67 bytes). Matched exactly, so a bare
/// point whose X coordinate happens to start with the right length byte is never mistaken
/// for the wrapped form (the bug fixed in N-10; same rule as `worm_log::node_key`).
pub fn import_key(public_key: &[u8]) -> Result<VerifyingKey, String> {
    let point = match public_key {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
        p => p,
    };
    VerifyingKey::from_sec1_bytes(point).map_err(|_| "import key is not a P-256 public key".into())
}

/// Wire prefix for a signed aerodrome bundle (A-6 form: `nadaero1.<hex body>.<hex sig>`).
pub const WIRE_PREFIX: &str = "nadaero1";
/// The person who imports (ADR-005, Product Owner decision 2).
pub const OFFICER_ROLE: &str = "data-officer";
/// The person who co-signs.
pub const SUPERVISOR_ROLE: &str = "supervisor";
/// Longest time between issuing an import challenge and the cards' answer.
pub const CHALLENGE_MAX_AGE: Duration = Duration::from_secs(60);
/// The NASR cycle length.
pub const CYCLE_DAYS: i64 = nexus_aero_reference::CYCLE_DAYS;
/// A cycle is posted 28 days before it takes effect, so a bundle may be imported at most this
/// many days early. Anything further ahead is wrongly dated.
pub const MAX_DAYS_EARLY: i64 = 28;

/// Signs bundles. The real one is the import key in a key store (E-2), outside the air gap.
pub trait BundleSigner {
    /// ECDSA P-256 over SHA-256(`message`), 64-byte `r || s`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// The import key held in a PKCS#11 key store.
pub struct KeyStoreBundleSigner<'a> {
    pub store: &'a nexus_keystore::KeyStore,
    pub key: &'a nexus_keystore::SigningKey,
}

impl BundleSigner for KeyStoreBundleSigner<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .sign(self.key, message)
            .map_err(|e| e.to_string())
    }
}

/// Signs an `aero.reference.v1` bundle (its exact bytes) into the wire form.
pub fn seal(signer: &dyn BundleSigner, bundle_json: &[u8]) -> Result<Vec<u8>, String> {
    let sig = signer.sign(bundle_json)?;
    Ok(seal_wire(WIRE_PREFIX, bundle_json, &sig))
}

/// SHA-256 of the signed bundle bytes, lowercase hex: what both cards approve.
pub fn bundle_digest(wire: &[u8]) -> String {
    hex(&Sha256::digest(wire))
}

/// The bytes both cards sign: this core, this challenge, this exact signed bundle, these two
/// cards. Changing any of them invalidates both card signatures.
pub fn request_bytes(
    core: &str,
    challenge: &[u8; 32],
    wire: &[u8],
    officer_cert: &[u8],
    supervisor_cert: &[u8],
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "bundle": bundle_digest(wire),
        "challenge": hex(challenge),
        "core": core,
        "officer_cert": hex(&Sha256::digest(officer_cert)),
        "supervisor_cert": hex(&Sha256::digest(supervisor_cert)),
        "type": "nad-aero-import-v1",
    }))
    .expect("request serialises")
}

/// One import attempt as the core's card readers deliver it.
#[derive(Debug, Clone)]
pub struct ImportRequest<'a> {
    pub wire: &'a [u8],
    pub challenge: [u8; 32],
    pub officer_cert: &'a [u8],
    /// DER ECDSA signature by the officer's card over [`request_bytes`]; `None` = no card.
    pub officer_sig: Option<&'a [u8]>,
    pub supervisor_cert: Option<&'a [u8]>,
    pub supervisor_sig: Option<&'a [u8]>,
}

/// Why an import was refused. Each is the `security.audit.v1` threat indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRefusal {
    ChallengeUnknownOrReplayed,
    ChallengeStale,
    NoOfficerCard,
    /// No supervisor co-sign: one person alone.
    NoCosign,
    /// A card failed the A-1a checks (indicator from `nexus_signin`).
    Card(&'static str),
    OfficerWrongRole,
    CosignerNotSupervisor,
    SamePerson,
    OfficerProofInvalid,
    CosignerProofInvalid,
    BundleMalformed,
    BundleUnsigned,
    BundleSignatureInvalid,
    /// Signed, but not a well-formed `aero.reference.v1` bundle.
    BundleContentInvalid,
    /// Not newer than the cycle held (rollback or replay).
    BundleRollback,
    /// Dates inconsistent, already expired, or too far ahead.
    BundleWronglyDated,
}

impl ImportRefusal {
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::ChallengeUnknownOrReplayed => "CHALLENGE_UNKNOWN_OR_REPLAYED",
            Self::ChallengeStale => "CHALLENGE_STALE",
            Self::NoOfficerCard => "NO_OFFICER_CARD",
            Self::NoCosign => "NO_COSIGN",
            Self::Card(i) => i,
            Self::OfficerWrongRole => "IMPORTER_NOT_DATA_OFFICER",
            Self::CosignerNotSupervisor => "COSIGNER_NOT_SUPERVISOR",
            Self::SamePerson => "SAME_PERSON",
            Self::OfficerProofInvalid => "OFFICER_CARD_PROOF_INVALID",
            Self::CosignerProofInvalid => "COSIGNER_CARD_PROOF_INVALID",
            Self::BundleMalformed => "AERO_BUNDLE_MALFORMED",
            Self::BundleUnsigned => "AERO_BUNDLE_UNSIGNED",
            Self::BundleSignatureInvalid => "AERO_BUNDLE_SIGNATURE_INVALID",
            Self::BundleContentInvalid => "AERO_BUNDLE_CONTENT_INVALID",
            Self::BundleRollback => "AERO_BUNDLE_ROLLBACK",
            Self::BundleWronglyDated => "AERO_BUNDLE_WRONGLY_DATED",
        }
    }
}

impl fmt::Display for ImportRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.indicator())
    }
}

/// The cycle the core holds after a successful import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub cycle_effective: String,
    pub cycle_expires: String,
    pub record_count: usize,
    /// SHA-256 of the FAA download, as recorded in the bundle (ADR-005).
    pub faa_sha256: String,
    /// SHA-256 of the signed bundle the two people approved.
    pub bundle_sha256: String,
    pub imported_by: String,
    pub cosigned_by: String,
    /// The signed bundle exactly as imported (R-3 pushes it on to the edges unchanged).
    pub wire: Vec<u8>,
}

/// The result of one import: the cycle now held, or why it was refused, and the audit events.
#[derive(Debug, Clone)]
pub struct Imported {
    pub result: Result<Held, ImportRefusal>,
    pub audit: Vec<Value>,
}

/// The core's import desk.
pub struct Importer {
    core: String,
    import_key: VerifyingKey,
    trust: TrustStore,
    held: Option<Held>,
    challenges: HashMap<[u8; 32], SystemTime>,
}

impl fmt::Debug for Importer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Importer")
            .field("core", &self.core)
            .field("held", &self.held.as_ref().map(|h| &h.cycle_effective))
            .finish_non_exhaustive()
    }
}

impl Importer {
    /// `import_public_key`: SEC1 point (or the key store's DER OCTET STRING form) of the import
    /// key. `trust`: the CA root and its revocation list, for the two people's cards.
    pub fn new(core: &str, import_public_key: &[u8], trust: TrustStore) -> Result<Self, String> {
        let import_key = import_key(import_public_key)?;
        Ok(Self {
            core: core.into(),
            import_key,
            trust,
            held: None,
            challenges: HashMap::new(),
        })
    }

    /// The cycle held now, if any.
    pub fn held(&self) -> Option<&Held> {
        self.held.as_ref()
    }

    /// A fresh single-use challenge for one import.
    pub fn challenge(&mut self, now: SystemTime) -> [u8; 32] {
        self.challenges
            .retain(|_, t| now.duration_since(*t).unwrap_or_default() <= CHALLENGE_MAX_AGE);
        let mut c = [0u8; 32];
        getrandom::fill(&mut c).expect("operating system random number generator");
        self.challenges.insert(c, now);
        c
    }

    /// Runs every check. A refusal changes nothing; either way the decision is audited.
    pub fn import(&mut self, req: &ImportRequest<'_>, now: SystemTime) -> Imported {
        let officer =
            nexus_signin::claimed_common_name(req.officer_cert).unwrap_or_else(|| "unknown".into());
        let resource = format!("core/{}/aero-reference", self.core);
        match self.check(req, now) {
            Ok(held) => {
                let audit = vec![event(
                    &officer,
                    OFFICER_ROLE,
                    &format!("{resource}/cycle-{}", held.cycle_effective),
                    Decision::Allow,
                    &[],
                    &format!(
                        "AERO_DATA_IMPORTED records={} faa_sha256={} bundle_sha256={}; co-signed by {}",
                        held.record_count, held.faa_sha256, held.bundle_sha256, held.cosigned_by
                    ),
                    now,
                )];
                self.held = Some(held.clone());
                Imported {
                    result: Ok(held),
                    audit,
                }
            }
            Err(r) => {
                let audit = vec![event(
                    &officer,
                    "unknown",
                    &resource,
                    Decision::Deny,
                    &[r.indicator()],
                    &format!("IMPORT_REFUSED bundle_sha256={}", bundle_digest(req.wire)),
                    now,
                )];
                Imported {
                    result: Err(r),
                    audit,
                }
            }
        }
    }

    fn check(&mut self, req: &ImportRequest<'_>, now: SystemTime) -> Result<Held, ImportRefusal> {
        use ImportRefusal::*;
        // Single use: the challenge is gone whatever happens next.
        let issued = self
            .challenges
            .remove(&req.challenge)
            .ok_or(ChallengeUnknownOrReplayed)?;
        if now.duration_since(issued).unwrap_or(Duration::MAX) > CHALLENGE_MAX_AGE {
            return Err(ChallengeStale);
        }
        // 1. Two people, each with a good card in the right role.
        let officer_sig = req.officer_sig.ok_or(NoOfficerCard)?;
        let (Some(sup_cert), Some(sup_sig)) = (req.supervisor_cert, req.supervisor_sig) else {
            return Err(NoCosign);
        };
        let t = unix(now) as i64;
        let (officer, _) = match self
            .trust
            .check_card_for(req.officer_cert, t, &[OFFICER_ROLE])
        {
            Ok(ok) => ok,
            Err(nexus_signin::Refusal::CertNoRole) => return Err(OfficerWrongRole),
            Err(r) => return Err(Card(r.indicator())),
        };
        let (supervisor, _) = match self.trust.check_card_for(sup_cert, t, &[SUPERVISOR_ROLE]) {
            Ok(ok) => ok,
            Err(nexus_signin::Refusal::CertNoRole) => return Err(CosignerNotSupervisor),
            Err(r) => return Err(Card(r.indicator())),
        };
        if officer == supervisor || sup_cert == req.officer_cert {
            return Err(SamePerson);
        }
        // 2. Both cards approved this exact bundle, at this core, for this challenge.
        let msg = request_bytes(
            &self.core,
            &req.challenge,
            req.wire,
            req.officer_cert,
            sup_cert,
        );
        verify_card_proof(req.officer_cert, &msg, officer_sig).map_err(|_| OfficerProofInvalid)?;
        verify_card_proof(sup_cert, &msg, sup_sig).map_err(|_| CosignerProofInvalid)?;
        // 3-6. The bundle itself: signature, contents, no rollback, dates (shared with the edge).
        let c = check_bundle(
            req.wire,
            &self.import_key,
            self.held.as_ref().map(|h| h.cycle_effective.as_str()),
            now,
            false,
        )?;
        Ok(Held {
            cycle_effective: iso(c.effective),
            cycle_expires: iso(c.expires),
            record_count: c.records,
            faa_sha256: c.faa_sha256,
            bundle_sha256: bundle_digest(req.wire),
            imported_by: officer,
            cosigned_by: supervisor,
            wire: req.wire.to_vec(),
        })
    }
}

/// Checks a signed bundle the same way at the core (R-2) and at every edge (R-3):
/// 3. import-key signature (A-6 wire check), before anything in it is read; 4. contents;
/// 5. newer than the cycle held (`held_effective`); 6. 28-day cycle, not expired, not too early.
pub(crate) fn check_bundle(
    wire: &[u8],
    import_key: &VerifyingKey,
    held_effective: Option<&str>,
    now: SystemTime,
    allow_expired: bool,
) -> Result<Contents, ImportRefusal> {
    use ImportRefusal::*;
    let body = open_wire(wire, WIRE_PREFIX, import_key).map_err(|r| match r {
        ListRefusal::Unsigned => BundleUnsigned,
        ListRefusal::SignatureInvalid => BundleSignatureInvalid,
        _ => BundleMalformed,
    })?;
    let mut c = contents(&body).ok_or(BundleContentInvalid)?;
    c.body = body;
    if let Some(h) = held_effective {
        if c.effective <= parse_date(h).ok_or(BundleRollback)? {
            return Err(BundleRollback);
        }
    }
    let today = utc_day(now).ok_or(BundleWronglyDated)?;
    if c.expires != c.effective + time::Duration::days(CYCLE_DAYS)
        || (c.expires <= today && !allow_expired)
        || c.effective > today + time::Duration::days(MAX_DAYS_EARLY)
    {
        return Err(BundleWronglyDated);
    }
    Ok(c)
}

/// The UTC calendar day of `t`.
pub(crate) fn utc_day(t: SystemTime) -> Option<Date> {
    Date::from_julian_day((unix(t) / 86_400) as i32 + 2_440_588).ok()
}

pub(crate) struct Contents {
    pub(crate) effective: Date,
    pub(crate) expires: Date,
    pub(crate) records: usize,
    pub(crate) faa_sha256: String,
    /// The checked bundle itself (R-6 reads the fields for the console's map layer).
    pub(crate) body: Vec<u8>,
}

/// The parts of `aero.reference.v1` the import depends on, all checked. None = not well formed.
fn contents(body: &[u8]) -> Option<Contents> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let o = v.as_object()?;
    let schema = nexus_schemas_required();
    if schema.iter().any(|k| !o.contains_key(*k)) {
        return None;
    }
    if o.get("schema_version")?.as_str()? != "1.0.0" {
        return None;
    }
    let source = o.get("source")?.as_object()?;
    if source.get("publication")?.as_str()? != "FAA NASR 28-day subscription" {
        return None;
    }
    let faa_sha256 = source.get("sha256")?.as_str()?.to_string();
    if faa_sha256.len() != 64
        || !faa_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let records = o.get("records")?.as_array()?;
    let count = o.get("record_count")?.as_u64()? as usize;
    if records.is_empty() || count != records.len() {
        return None;
    }
    // Keyed by FAA LID: present, sorted, no duplicates (R-1 builds them this way).
    let mut last: Option<&str> = None;
    for r in records {
        let lid = r.get("lid")?.as_str()?;
        if lid.is_empty() || last.is_some_and(|l| l >= lid) {
            return None;
        }
        last = Some(lid);
    }
    // R-4: airspace, when carried, is checked as closely as the records.
    if o.contains_key("airspace")
        || o.contains_key("airspace_source")
        || o.contains_key("airspace_count")
    {
        airspace_ok(o)?;
    }
    Some(Contents {
        effective: parse_date(o.get("cycle_effective")?.as_str()?)?,
        expires: parse_date(o.get("cycle_expires")?.as_str()?)?,
        records: count,
        faa_sha256,
        body: Vec::new(),
    })
}

/// R-4: the `airspace` part of a bundle. All three keys or none; ids sorted and unique; every
/// volume B, C or D with whole-foot limits; every ring closed, at least 4 points, on the globe;
/// at least one outer ring. None = not well formed (the bundle is refused).
fn airspace_ok(o: &serde_json::Map<String, Value>) -> Option<()> {
    let source = o.get("airspace_source")?.as_object()?;
    if source.get("publication")?.as_str()? != "FAA NASR 28-day subscription"
        || source.get("file")?.as_str()? != "Class_Airspace.shp"
        || source.get("datum")?.as_str()? != "NAD83"
    {
        return None;
    }
    let list = o.get("airspace")?.as_array()?;
    if list.is_empty() || o.get("airspace_count")?.as_u64()? as usize != list.len() {
        return None;
    }
    let mut last: Option<&str> = None;
    for a in list {
        let id = a.get("id")?.as_str()?;
        if id.is_empty() || last.is_some_and(|l| l >= id) {
            return None;
        }
        last = Some(id);
        if !matches!(a.get("class")?.as_str()?, "B" | "C" | "D") {
            return None;
        }
        let limit = |k: &str| -> Option<(i64, &str)> {
            let l = a.get(k)?.as_object()?;
            let ft = l.get("ft")?.as_i64()?;
            let r = l.get("reference")?.as_str()?;
            l.get("inclusive")?.as_bool()?;
            ((0..=60_000).contains(&ft) && matches!(r, "SFC" | "MSL")).then_some((ft, r))
        };
        let (floor, ceiling) = (limit("floor")?, limit("ceiling")?);
        if floor.1 == ceiling.1 && floor.0 >= ceiling.0 {
            return None;
        }
        let rings = a.get("rings")?.as_array()?;
        let mut outer = false;
        for r in rings {
            outer |= !r.get("hole")?.as_bool()?;
            let pts = r.get("points")?.as_array()?;
            if pts.len() < 4 || pts.first()? != pts.last()? {
                return None;
            }
            for p in pts {
                let p = p.as_array()?;
                let (lon, lat) = (p.first()?.as_f64()?, p.get(1)?.as_f64()?);
                if p.len() != 2
                    || !(-180.0..=180.0).contains(&lon)
                    || !(-90.0..=90.0).contains(&lat)
                {
                    return None;
                }
            }
        }
        if !outer {
            return None;
        }
    }
    Some(())
}

fn nexus_schemas_required() -> Vec<&'static str> {
    vec![
        "schema_version",
        "cycle_effective",
        "cycle_expires",
        "source",
        "record_count",
        "records",
    ]
}

/// `YYYY-MM-DD` only.
pub(crate) fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i32 = s[0..4].parse().ok()?;
    let m: u8 = s[5..7].parse().ok()?;
    let d: u8 = s[8..10].parse().ok()?;
    Date::from_calendar_date(y, Month::try_from(m).ok()?, d).ok()
}

pub(crate) fn iso(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

pub(crate) fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn event(
    principal: &str,
    role: &str,
    resource: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
    now: SystemTime,
) -> Value {
    let actor = LoginRequest {
        principal: principal.into(),
        role: role.into(),
        local: true,
        device_fingerprint: "core-import-desk".into(),
        source_ip: "local".into(),
    };
    audit_event(
        &actor,
        "AERO_DATA_IMPORT",
        resource,
        decision,
        indicators,
        response,
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_strict() {
        assert_eq!(
            parse_date("2026-10-01").map(iso).as_deref(),
            Some("2026-10-01")
        );
        for bad in [
            "2026-1-01",
            "2026-13-01",
            "2026-02-30",
            "26-10-01",
            "2026/10/01",
            "",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_schema_list_matches_the_schema_file() {
        let s = include_str!("../../../schemas/aero.reference.v1.json");
        let v: Value = serde_json::from_str(s).unwrap();
        let want: Vec<&str> = v["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(nexus_schemas_required(), want);
    }
}
