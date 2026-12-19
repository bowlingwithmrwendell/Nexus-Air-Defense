//! Release build checks and the signed release manifest (RL-1, #475; SP-6 Q1, Q2, Q8, Q9).
//!
//! ```text
//!  OUTSIDE THE AIR GAP
//!  tag vX.Y.Z ─► vendor (Cargo.lock + vendor.tar) ─┬─► build A ─┐
//!                                                  └─► build B ─┴─► compare_builds()
//!                                                                  any byte differs ─► NO RELEASE,
//!                                                                  the report names the artefact
//!  release.manifest.v1 (unsigned) ─► officer 1 signs in their key store ─┐
//!                                    officer 2 signs in their key store ─┴─► seal() ─► nadrel1 wire
//!
//!  ANYWHERE, OFFLINE: verify(wire, root-signed key list) ─► Manifest, or a refusal
//! ```
//!
//! Rules this crate keeps:
//!
//! * **2 of 3, different people.** A release needs valid signatures from at least
//!   [`THRESHOLD`] keys that are in the root-signed key list, held by different release officers.
//!   One signature, the same key twice, two keys of one officer, or a key not in the list is
//!   refused.
//! * **Signature first.** Nothing in the manifest is parsed before the signatures pass.
//! * **Any bad signature refuses the whole release.** A forged signature next to two good ones
//!   is a sign of tampering, not something to count around (fail closed).
//! * **Nothing online.** Signing happens in each officer's PKCS#11 key store (E-2); verifying
//!   needs only the root public key and the key list, both carried in.
//! * **Every bundle carries its sources:** the manifest must list `Cargo.lock` and the
//!   vendored-source archive [`VENDOR_ARCHIVE`] (Q9).
//!
//! RL-7 (#481) adds the key ceremony, key rotation, the expiry warning ladder and the
//! Product Owner's approval for raising the floor: see [`keys`]. RL-2 (#476) adds the two-person import at the core and the version and floor
//! checks against what the core already holds.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_revocation::{hex, open_wire, seal_wire, ListRefusal};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::{Date, Month};

/// RL-7 (#481): key list rotation, the expiry warning ladder, Product Owner floor approval.
pub mod keys;

/// Wire prefix of a signed release manifest: `nadrel1.<hex manifest>.<key id>:<hex sig>…`.
pub const RELEASE_PREFIX: &str = "nadrel1";
/// Wire prefix of the root-signed release key list (A-6 form, one root signature).
pub const KEYS_PREFIX: &str = "nadkeys1";
/// How many different release officers must sign (SP-6 Q2: 2 of 3).
pub const THRESHOLD: usize = 2;
/// The manifest's schema version (`schemas/release.manifest.v1.json`).
pub const SCHEMA_VERSION: &str = "1.0.0";
/// The dependency lock file every bundle carries.
pub const LOCK_FILE: &str = "Cargo.lock";
/// The vendored-source archive every bundle carries (made with `cargo vendor`, Q9).
pub const VENDOR_ARCHIVE: &str = "vendor.tar";
/// The key list's `type` field.
pub const KEY_LIST_TYPE: &str = "nad-release-keys-v1";

// ---- versions -------------------------------------------------------------------------------

/// A release version `MAJOR.MINOR.PATCH`, compared numerically (1.10.0 > 1.9.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    /// Parses `X.Y.Z` with plain decimal numbers; nothing else (no `v`, no suffix).
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let mut num = || -> Option<u64> {
            let p = parts.next()?;
            if p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return None;
            }
            p.parse().ok()
        };
        let v = Self(num()?, num()?, num()?);
        parts.next().is_none().then_some(v)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

// ---- the manifest ---------------------------------------------------------------------------

/// One file of the release, as listed in the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artefact {
    pub name: String,
    pub size: u64,
    /// Lowercase hex SHA-256 of the file's bytes.
    pub sha256: String,
}

impl Artefact {
    /// Hashes `bytes` under `name`.
    pub fn of(name: &str, bytes: &[u8]) -> Self {
        Self {
            name: name.to_string(),
            size: bytes.len() as u64,
            sha256: hex(&Sha256::digest(bytes)),
        }
    }

    fn to_json(&self) -> Value {
        json!({"name": self.name, "size": self.size, "sha256": self.sha256})
    }
}

/// A checked `release.manifest.v1`. Only [`Manifest::parse`] makes one, so every field holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: Version,
    /// The lowest release a node may ever run again after this one (rollback floor).
    pub floor: Version,
    /// The one release a node may roll back to; `None` for a "no rollback" release.
    pub rollback_to: Option<Version>,
    /// The git commit the release was built from (40 hex).
    pub commit: String,
    /// Unix seconds after which the manifest no longer allows a new install.
    pub expires: u64,
    pub artefacts: Vec<Artefact>,
    /// SHA-256 of each binary the node may run (A-10 containment), lowercase hex, sorted.
    pub binary_allowlist: Vec<String>,
    /// The boot measurement baseline (E-6 posture), in `nexus_posture::Baseline` JSON form.
    pub pcr_baseline: Value,
    /// The replication frame format this release writes (N-7; readable by the release before).
    pub replication_frame_version: u32,
    /// The data schemas this release speaks, e.g. `telemetry.track.v3`.
    pub schemas: Vec<String>,
}

/// Why a manifest's contents are not acceptable. Each is the audit indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    NotJson,
    /// A required field is missing, has the wrong type, or there is a field nobody asked for.
    Field(&'static str),
    UnknownField(String),
    SchemaVersion,
    /// `floor` above `version`, or `rollback_to` not between `floor` and `version`.
    VersionOrder,
    /// Two artefacts with the same name, or a name with a path in it.
    ArtefactName(String),
    /// `Cargo.lock` or the vendored-source archive is not in the bundle (Q9).
    SourcesMissing(&'static str),
    /// A binary on the allowlist is not one of the artefacts' hashes.
    AllowlistNotInBundle(String),
}

impl ManifestError {
    pub fn indicator(&self) -> String {
        match self {
            Self::NotJson => "MANIFEST_NOT_JSON".into(),
            Self::Field(f) => format!("MANIFEST_FIELD:{f}"),
            Self::UnknownField(f) => format!("MANIFEST_UNKNOWN_FIELD:{f}"),
            Self::SchemaVersion => "MANIFEST_SCHEMA_VERSION".into(),
            Self::VersionOrder => "MANIFEST_VERSION_ORDER".into(),
            Self::ArtefactName(n) => format!("MANIFEST_ARTEFACT_NAME:{n}"),
            Self::SourcesMissing(n) => format!("MANIFEST_SOURCES_MISSING:{n}"),
            Self::AllowlistNotInBundle(h) => format!("MANIFEST_ALLOWLIST_NOT_IN_BUNDLE:{h}"),
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.indicator())
    }
}

const MANIFEST_FIELDS: [&str; 11] = [
    "schema_version",
    "version",
    "floor",
    "rollback_to",
    "commit",
    "expires",
    "artefacts",
    "binary_allowlist",
    "pcr_baseline",
    "replication_frame_version",
    "schemas",
];

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Manifest {
    /// Parses and checks a manifest's exact bytes. Refuses anything the schema does not allow.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let v: Value = serde_json::from_slice(bytes).map_err(|_| ManifestError::NotJson)?;
        let obj = v.as_object().ok_or(ManifestError::NotJson)?;
        if let Some(extra) = obj.keys().find(|k| !MANIFEST_FIELDS.contains(&k.as_str())) {
            return Err(ManifestError::UnknownField(extra.clone()));
        }
        if v["schema_version"] != SCHEMA_VERSION {
            return Err(ManifestError::SchemaVersion);
        }
        let ver = |f: &'static str| {
            v[f].as_str()
                .and_then(Version::parse)
                .ok_or(ManifestError::Field(f))
        };
        let version = ver("version")?;
        let floor = ver("floor")?;
        let rollback_to = match &v["rollback_to"] {
            Value::Null if obj.contains_key("rollback_to") => None,
            Value::String(s) => Some(Version::parse(s).ok_or(ManifestError::Field("rollback_to"))?),
            _ => return Err(ManifestError::Field("rollback_to")),
        };
        if floor > version || rollback_to.is_some_and(|r| r < floor || r >= version) {
            return Err(ManifestError::VersionOrder);
        }
        let commit = v["commit"]
            .as_str()
            .filter(|c| is_hex(c, 40))
            .ok_or(ManifestError::Field("commit"))?
            .to_string();
        let expires = v["expires"]
            .as_str()
            .and_then(parse_utc)
            .ok_or(ManifestError::Field("expires"))?;

        let list = v["artefacts"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(ManifestError::Field("artefacts"))?;
        let mut artefacts = Vec::with_capacity(list.len());
        let mut names = BTreeSet::new();
        for a in list {
            let o = a.as_object().ok_or(ManifestError::Field("artefacts"))?;
            if o.len() != 3 {
                return Err(ManifestError::Field("artefacts"));
            }
            let name = o
                .get("name")
                .and_then(Value::as_str)
                .ok_or(ManifestError::Field("artefacts.name"))?;
            if name.is_empty()
                || name.contains(['/', '\\'])
                || name == "."
                || name == ".."
                || !names.insert(name)
            {
                return Err(ManifestError::ArtefactName(name.to_string()));
            }
            let size = o
                .get("size")
                .and_then(Value::as_u64)
                .ok_or(ManifestError::Field("artefacts.size"))?;
            let sha256 = o
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|h| is_hex(h, 64))
                .ok_or(ManifestError::Field("artefacts.sha256"))?;
            artefacts.push(Artefact {
                name: name.to_string(),
                size,
                sha256: sha256.to_string(),
            });
        }
        for needed in [LOCK_FILE, VENDOR_ARCHIVE] {
            if !names.contains(needed) {
                return Err(ManifestError::SourcesMissing(needed));
            }
        }

        let allow = v["binary_allowlist"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(ManifestError::Field("binary_allowlist"))?;
        let hashes: BTreeSet<&str> = artefacts.iter().map(|a| a.sha256.as_str()).collect();
        let mut binary_allowlist = Vec::new();
        for h in allow {
            let h = h
                .as_str()
                .filter(|h| is_hex(h, 64))
                .ok_or(ManifestError::Field("binary_allowlist"))?;
            if !hashes.contains(h) {
                return Err(ManifestError::AllowlistNotInBundle(h.to_string()));
            }
            binary_allowlist.push(h.to_string());
        }
        binary_allowlist.sort();
        binary_allowlist.dedup();

        let pcr_baseline = v["pcr_baseline"].clone();
        let pcrs_ok = pcr_baseline["algorithm"] == "sha256"
            && pcr_baseline["pcrs"].as_object().is_some_and(|m| {
                !m.is_empty()
                    && m.iter().all(|(k, h)| {
                        k.parse::<u8>().is_ok_and(|i| i <= 23)
                            && h.as_str().is_some_and(|h| is_hex(h, 64))
                    })
            });
        if !pcrs_ok {
            return Err(ManifestError::Field("pcr_baseline"));
        }
        let replication_frame_version = v["replication_frame_version"]
            .as_u64()
            .filter(|n| *n >= 1)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(ManifestError::Field("replication_frame_version"))?;
        let schemas = v["schemas"]
            .as_array()
            .filter(|a| !a.is_empty())
            .and_then(|a| {
                a.iter()
                    .map(|s| s.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or(ManifestError::Field("schemas"))?;

        Ok(Self {
            version,
            floor,
            rollback_to,
            commit,
            expires,
            artefacts,
            binary_allowlist,
            pcr_baseline,
            replication_frame_version,
            schemas,
        })
    }

    /// The manifest as canonical JSON bytes (keys sorted, no spaces): what the officers sign.
    pub fn to_bytes(&self) -> Vec<u8> {
        let v = json!({
            "schema_version": SCHEMA_VERSION,
            "version": self.version.to_string(),
            "floor": self.floor.to_string(),
            "rollback_to": self.rollback_to.map(|r| r.to_string()),
            "commit": self.commit,
            "expires": format_utc(self.expires),
            "artefacts": self.artefacts.iter().map(Artefact::to_json).collect::<Vec<_>>(),
            "binary_allowlist": self.binary_allowlist,
            "pcr_baseline": self.pcr_baseline,
            "replication_frame_version": self.replication_frame_version,
            "schemas": self.schemas,
        });
        serde_json::to_vec(&v).expect("manifest serialises")
    }

    /// The artefact with that name, if listed.
    pub fn artefact(&self, name: &str) -> Option<&Artefact> {
        self.artefacts.iter().find(|a| a.name == name)
    }

    /// Whether a new install may still start at `now`. An expired manifest blocks new installs
    /// only; it never stops software that is already running (SP-6 F12).
    pub fn allows_install_at(&self, now: SystemTime) -> bool {
        unix(now) < self.expires
    }

    /// Checks every artefact file in `dir` against the manifest: present, same size, same hash.
    /// Returns the first artefact that does not match.
    pub fn check_files(&self, dir: &Path) -> Result<(), BuildMismatch> {
        for a in &self.artefacts {
            let bytes = std::fs::read(dir.join(&a.name))
                .map_err(|_| BuildMismatch::MissingInB(a.name.clone()))?;
            let got = Artefact::of(&a.name, &bytes);
            if got.sha256 != a.sha256 || got.size != a.size {
                return Err(BuildMismatch::Differs {
                    name: a.name.clone(),
                    a: a.sha256.clone(),
                    b: got.sha256,
                });
            }
        }
        Ok(())
    }
}

// ---- the root-signed key list ---------------------------------------------------------------

/// One release key: who holds it and its public half.
#[derive(Debug, Clone)]
pub struct ReleaseKey {
    /// Short id that each signature names, e.g. `rk-2026-a`.
    pub id: String,
    /// The release officer holding it. One officer holds at most one key in a list.
    pub officer: String,
    pub key: VerifyingKey,
}

/// The release keys the offline root has approved (TUF-style root role). RL-7 adds rotation
/// and the expiry ladder; RL-1 only needs "a key not in this list is refused".
#[derive(Debug, Clone)]
pub struct KeyList {
    pub version: u64,
    /// Unix seconds; after this the list approves nothing.
    pub expires: u64,
    pub keys: Vec<ReleaseKey>,
    /// The Product Owner's key, which approves raising the floor (RL-7, SP-6 Q7). Never one of
    /// the release officers: approving a no-rollback release is a separate person's call.
    pub product_owner: Option<ReleaseKey>,
}

/// Why a key list is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyListRefusal {
    /// The A-6 wire check failed (malformed, unsigned, not signed by the root).
    Wire(ListRefusal),
    Malformed(&'static str),
    /// Two keys with one id, or one officer holding two keys.
    Duplicate(String),
    /// Fewer keys than the threshold: no release could ever be signed.
    TooFewKeys,
    Expired,
}

impl KeyListRefusal {
    pub fn indicator(&self) -> String {
        match self {
            Self::Wire(r) => format!("KEY_LIST_{r:?}").to_uppercase(),
            Self::Malformed(f) => format!("KEY_LIST_MALFORMED:{f}"),
            Self::Duplicate(d) => format!("KEY_LIST_DUPLICATE:{d}"),
            Self::TooFewKeys => "KEY_LIST_TOO_FEW_KEYS".into(),
            Self::Expired => "KEY_LIST_EXPIRED".into(),
        }
    }
}

impl fmt::Display for KeyListRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.indicator())
    }
}

/// A P-256 public key from either form: a bare SEC1 point, or the key store's DER OCTET STRING
/// around an uncompressed point (`04 41 04 …`), matched exactly (same rule as R-2's import key).
pub fn public_key(bytes: &[u8]) -> Option<VerifyingKey> {
    let point = match bytes {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
        p => p,
    };
    VerifyingKey::from_sec1_bytes(point).ok()
}

/// The key list body the root signs. Keys are given as `(id, officer, SEC1 public key)`.
pub fn key_list_body(version: u64, expires: u64, keys: &[(&str, &str, &[u8])]) -> Vec<u8> {
    key_list_body_with_owner(version, expires, keys, None)
}

/// [`key_list_body`] with the Product Owner's key `(id, person, SEC1 public key)` (RL-7).
pub fn key_list_body_with_owner(
    version: u64,
    expires: u64,
    keys: &[(&str, &str, &[u8])],
    owner: Option<(&str, &str, &[u8])>,
) -> Vec<u8> {
    let entry = |(id, officer, pk): &(&str, &str, &[u8])| json!({"id": id, "officer": officer, "public_key": hex(pk)});
    let mut body = json!({
        "type": KEY_LIST_TYPE,
        "version": version,
        "expires": format_utc(expires),
        "keys": keys.iter().map(entry).collect::<Vec<_>>(),
    });
    if let Some(o) = owner {
        body["product_owner"] = entry(&o);
    }
    serde_json::to_vec(&body).expect("key list serialises")
}

fn key_entry(k: &Value) -> Result<ReleaseKey, KeyListRefusal> {
    let id = k["id"]
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains([':', '.']))
        .ok_or(KeyListRefusal::Malformed("keys.id"))?;
    let officer = k["officer"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(KeyListRefusal::Malformed("keys.officer"))?;
    let key = k["public_key"]
        .as_str()
        .and_then(unhex)
        .and_then(|b| public_key(&b))
        .ok_or(KeyListRefusal::Malformed("keys.public_key"))?;
    Ok(ReleaseKey {
        id: id.to_string(),
        officer: officer.to_string(),
        key,
    })
}

/// Wraps a root signature (64-byte `r || s` over the body) around a key list body.
pub fn seal_key_list(body: &[u8], root_signature: &[u8]) -> Vec<u8> {
    seal_wire(KEYS_PREFIX, body, root_signature)
}

impl KeyList {
    /// Checks the root's signature first, then the contents, then the expiry.
    pub fn open(wire: &[u8], root: &VerifyingKey, now: SystemTime) -> Result<Self, KeyListRefusal> {
        let body = open_wire(wire, KEYS_PREFIX, root).map_err(KeyListRefusal::Wire)?;
        let v: Value =
            serde_json::from_slice(&body).map_err(|_| KeyListRefusal::Malformed("json"))?;
        if v["type"] != KEY_LIST_TYPE {
            return Err(KeyListRefusal::Malformed("type"));
        }
        let version = v["version"]
            .as_u64()
            .filter(|n| *n >= 1)
            .ok_or(KeyListRefusal::Malformed("version"))?;
        let expires = v["expires"]
            .as_str()
            .and_then(parse_utc)
            .ok_or(KeyListRefusal::Malformed("expires"))?;
        let list = v["keys"]
            .as_array()
            .ok_or(KeyListRefusal::Malformed("keys"))?;
        let (mut ids, mut officers) = (BTreeSet::new(), BTreeSet::new());
        let mut keys = Vec::new();
        for k in list {
            let key = key_entry(k)?;
            if !ids.insert(key.id.clone()) {
                return Err(KeyListRefusal::Duplicate(key.id));
            }
            if !officers.insert(key.officer.clone()) {
                return Err(KeyListRefusal::Duplicate(key.officer));
            }
            keys.push(key);
        }
        let product_owner = match v.get("product_owner") {
            None => None,
            Some(o) => {
                let po = key_entry(o)?;
                // The Product Owner is a separate person from every release officer.
                if !ids.insert(po.id.clone()) {
                    return Err(KeyListRefusal::Duplicate(po.id));
                }
                if officers.contains(&po.officer) {
                    return Err(KeyListRefusal::Duplicate(po.officer));
                }
                Some(po)
            }
        };
        if keys.len() < THRESHOLD {
            return Err(KeyListRefusal::TooFewKeys);
        }
        if unix(now) >= expires {
            return Err(KeyListRefusal::Expired);
        }
        Ok(Self {
            version,
            expires,
            keys,
            product_owner,
        })
    }

    fn key(&self, id: &str) -> Option<&ReleaseKey> {
        self.keys.iter().find(|k| k.id == id)
    }
}

// ---- signing and verifying a release --------------------------------------------------------

/// Signs with one release officer's key. The real one is [`KeyStoreSigner`]; nothing in this
/// crate ever holds a private key.
pub trait ReleaseSigner {
    /// ECDSA P-256 over SHA-256(`message`), 64-byte `r || s`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// An officer's release key in a PKCS#11 key store (E-2): it never leaves the store.
pub struct KeyStoreSigner<'a> {
    pub store: &'a nexus_keystore::KeyStore,
    pub key: &'a nexus_keystore::SigningKey,
}

impl ReleaseSigner for KeyStoreSigner<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .sign(self.key, message)
            .map_err(|e| e.to_string())
    }
}

/// One officer's signature over the manifest bytes, named by key id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfficerSignature {
    pub key_id: String,
    pub signature: Vec<u8>,
}

impl OfficerSignature {
    /// The text form an officer hands over: `<key id>:<hex r‖s>`.
    pub fn to_text(&self) -> String {
        format!("{}:{}", self.key_id, hex(&self.signature))
    }

    pub fn from_text(s: &str) -> Option<Self> {
        let (id, sig) = s.trim().split_once(':')?;
        if id.is_empty() || id.contains('.') {
            return None;
        }
        Some(Self {
            key_id: id.to_string(),
            signature: unhex(sig)?,
        })
    }
}

/// One officer signs the manifest's exact bytes with their key.
pub fn sign(
    signer: &dyn ReleaseSigner,
    key_id: &str,
    manifest: &[u8],
) -> Result<OfficerSignature, String> {
    Ok(OfficerSignature {
        key_id: key_id.to_string(),
        signature: signer.sign(manifest)?,
    })
}

/// Puts the manifest bytes and the officers' signatures together:
/// `nadrel1.<hex manifest>.<key id>:<hex sig>.<key id>:<hex sig>`.
pub fn seal(manifest: &[u8], signatures: &[OfficerSignature]) -> Vec<u8> {
    let mut out = format!("{RELEASE_PREFIX}.{}", hex(manifest));
    for s in signatures {
        out.push('.');
        out.push_str(&s.to_text());
    }
    out.into_bytes()
}

/// Why a signed release is refused. Each is the `security.audit.v1` threat indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseRefusal {
    Malformed,
    Unsigned,
    /// A signature names a key that is not in the root-signed list.
    UnknownKey(String),
    /// The same key signed twice.
    DuplicateKey(String),
    /// A signature does not verify (forged, or the manifest changed after signing).
    SignatureInvalid(String),
    /// Fewer than [`THRESHOLD`] different officers signed.
    BelowThreshold {
        officers: usize,
    },
    Manifest(ManifestError),
    /// The manifest has expired: no new install may start.
    Expired,
}

impl ReleaseRefusal {
    pub fn indicator(&self) -> String {
        match self {
            Self::Malformed => "RELEASE_MALFORMED".into(),
            Self::Unsigned => "RELEASE_UNSIGNED".into(),
            Self::UnknownKey(k) => format!("RELEASE_UNKNOWN_KEY:{k}"),
            Self::DuplicateKey(k) => format!("RELEASE_DUPLICATE_KEY:{k}"),
            Self::SignatureInvalid(k) => format!("RELEASE_SIGNATURE_INVALID:{k}"),
            Self::BelowThreshold { officers } => {
                format!("RELEASE_BELOW_THRESHOLD:{officers}_OF_{THRESHOLD}")
            }
            Self::Manifest(m) => format!("RELEASE_{}", m.indicator()),
            Self::Expired => "RELEASE_EXPIRED".into(),
        }
    }
}

impl fmt::Display for ReleaseRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.indicator())
    }
}

/// Checks a signed release against the root-signed key list. **Signatures first**: the manifest
/// is parsed only after at least [`THRESHOLD`] different officers' keys have verified it and no
/// signature has failed.
pub fn verify(wire: &[u8], keys: &KeyList, now: SystemTime) -> Result<Manifest, ReleaseRefusal> {
    let text = std::str::from_utf8(wire).map_err(|_| ReleaseRefusal::Malformed)?;
    let mut parts = text.split('.');
    if parts.next() != Some(RELEASE_PREFIX) {
        return Err(ReleaseRefusal::Malformed);
    }
    let manifest = parts
        .next()
        .and_then(unhex)
        .ok_or(ReleaseRefusal::Malformed)?;
    let sigs: Vec<&str> = parts.collect();
    if sigs.is_empty() || sigs == [""] {
        return Err(ReleaseRefusal::Unsigned);
    }
    let mut seen_keys = BTreeSet::new();
    let mut officers = BTreeSet::new();
    for s in sigs {
        let s = OfficerSignature::from_text(s).ok_or(ReleaseRefusal::Malformed)?;
        let key = keys
            .key(&s.key_id)
            .ok_or_else(|| ReleaseRefusal::UnknownKey(s.key_id.clone()))?;
        if !seen_keys.insert(s.key_id.clone()) {
            return Err(ReleaseRefusal::DuplicateKey(s.key_id));
        }
        let sig = Signature::from_slice(&s.signature)
            .map_err(|_| ReleaseRefusal::SignatureInvalid(s.key_id.clone()))?;
        key.key
            .verify(&manifest, &sig)
            .map_err(|_| ReleaseRefusal::SignatureInvalid(s.key_id.clone()))?;
        officers.insert(key.officer.clone());
    }
    if officers.len() < THRESHOLD {
        return Err(ReleaseRefusal::BelowThreshold {
            officers: officers.len(),
        });
    }
    let m = Manifest::parse(&manifest).map_err(ReleaseRefusal::Manifest)?;
    if !m.allows_install_at(now) {
        return Err(ReleaseRefusal::Expired);
    }
    Ok(m)
}

// ---- reproducible builds --------------------------------------------------------------------

/// Why two builds of the same tag are not the same. Any of these means **no release** (Q8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildMismatch {
    /// The artefact is in build A but not in build B.
    MissingInB(String),
    /// The artefact is in build B but not in build A.
    MissingInA(String),
    /// Same name, different bytes.
    Differs { name: String, a: String, b: String },
    /// A build directory could not be read.
    Unreadable(String),
    /// A build produced no artefacts at all.
    Empty,
}

impl fmt::Display for BuildMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingInB(n) => write!(f, "NO RELEASE: {n} is in build A but not in build B"),
            Self::MissingInA(n) => write!(f, "NO RELEASE: {n} is in build B but not in build A"),
            Self::Differs { name, a, b } => {
                write!(
                    f,
                    "NO RELEASE: {name} differs between the builds (A sha256 {a}, B sha256 {b})"
                )
            }
            Self::Unreadable(p) => write!(f, "NO RELEASE: cannot read {p}"),
            Self::Empty => write!(f, "NO RELEASE: the build produced no artefacts"),
        }
    }
}

/// Every regular file directly in `dir` as an artefact, sorted by name. Sub-directories and
/// links are refused: a release directory is flat, so nothing can hide in it.
pub fn artefacts_in(dir: &Path) -> Result<Vec<Artefact>, BuildMismatch> {
    let unreadable = |p: &Path| BuildMismatch::Unreadable(p.display().to_string());
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in std::fs::read_dir(dir).map_err(|_| unreadable(dir))? {
        let entry = entry.map_err(|_| unreadable(dir))?;
        let path = entry.path();
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|_| unreadable(&path))?
            .file_type();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| unreadable(&path))?;
        if !kind.is_file() {
            return Err(unreadable(&path));
        }
        files.insert(name, path);
    }
    files
        .into_iter()
        .map(|(name, path)| {
            let bytes = std::fs::read(&path).map_err(|_| unreadable(&path))?;
            Ok(Artefact::of(&name, &bytes))
        })
        .collect()
}

/// Compares two independent builds of the same tag, file by file. Returns the artefacts (from
/// build A) only if every file is in both builds and identical bit for bit; otherwise the first
/// difference, by name.
pub fn compare_builds(a_dir: &Path, b_dir: &Path) -> Result<Vec<Artefact>, BuildMismatch> {
    let a = artefacts_in(a_dir)?;
    let b = artefacts_in(b_dir)?;
    if a.is_empty() || b.is_empty() {
        return Err(BuildMismatch::Empty);
    }
    compare_artefacts(&a, &b)?;
    Ok(a)
}

/// The comparison itself, on two hashed lists sorted by name.
pub fn compare_artefacts(a: &[Artefact], b: &[Artefact]) -> Result<(), BuildMismatch> {
    let bm: BTreeMap<&str, &Artefact> = b.iter().map(|x| (x.name.as_str(), x)).collect();
    let am: BTreeMap<&str, &Artefact> = a.iter().map(|x| (x.name.as_str(), x)).collect();
    for x in a {
        match bm.get(x.name.as_str()) {
            None => return Err(BuildMismatch::MissingInB(x.name.clone())),
            Some(y) if y.sha256 != x.sha256 || y.size != x.size => {
                return Err(BuildMismatch::Differs {
                    name: x.name.clone(),
                    a: x.sha256.clone(),
                    b: y.sha256.clone(),
                })
            }
            Some(_) => {}
        }
    }
    if let Some(y) = b.iter().find(|y| !am.contains_key(y.name.as_str())) {
        return Err(BuildMismatch::MissingInA(y.name.clone()));
    }
    Ok(())
}

/// Builds an unsigned manifest from release inputs and the compared artefacts. `binaries` names
/// the artefacts that are programs; their hashes become the binary allowlist (A-10).
pub struct ManifestInputs<'a> {
    pub version: &'a str,
    pub floor: &'a str,
    pub rollback_to: Option<&'a str>,
    pub commit: &'a str,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub expires: &'a str,
    pub binaries: &'a [&'a str],
    pub pcr_baseline: Value,
    pub replication_frame_version: u32,
    pub schemas: Vec<String>,
}

/// Fills in a manifest and checks it exactly as a verifier will.
pub fn build_manifest(
    inputs: &ManifestInputs<'_>,
    artefacts: &[Artefact],
) -> Result<Manifest, ManifestError> {
    let mut allow = Vec::new();
    for b in inputs.binaries {
        let a = artefacts
            .iter()
            .find(|a| a.name == *b)
            .ok_or_else(|| ManifestError::ArtefactName((*b).to_string()))?;
        allow.push(a.sha256.clone());
    }
    let v = json!({
        "schema_version": SCHEMA_VERSION,
        "version": inputs.version,
        "floor": inputs.floor,
        "rollback_to": inputs.rollback_to,
        "commit": inputs.commit,
        "expires": inputs.expires,
        "artefacts": artefacts.iter().map(Artefact::to_json).collect::<Vec<_>>(),
        "binary_allowlist": allow,
        "pcr_baseline": inputs.pcr_baseline,
        "replication_frame_version": inputs.replication_frame_version,
        "schemas": inputs.schemas,
    });
    Manifest::parse(&serde_json::to_vec(&v).expect("serialises"))
}

// ---- small helpers --------------------------------------------------------------------------

/// Unix seconds of `t` (0 before 1970).
pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses exactly `YYYY-MM-DDTHH:MM:SSZ` (UTC) into Unix seconds.
pub fn parse_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = &s[r];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let date = Date::from_calendar_date(
        n(0..4)? as i32,
        Month::try_from(n(5..7)? as u8).ok()?,
        n(8..10)? as u8,
    )
    .ok()?;
    let (h, mi, se) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let days = date.to_julian_day() as i64
        - Date::from_calendar_date(1970, Month::January, 1)
            .ok()?
            .to_julian_day() as i64;
    let secs = days * 86_400 + i64::from(h * 3600 + mi * 60 + se);
    u64::try_from(secs).ok()
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(secs: u64) -> String {
    let epoch = Date::from_calendar_date(1970, Month::January, 1).expect("valid date");
    let days = (secs / 86_400) as i32;
    let date = Date::from_julian_day(epoch.to_julian_day() + days).expect("date in range");
    let rem = secs % 86_400;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year(),
        u8::from(date.month()),
        date.day(),
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Lowercase hex to bytes; `None` for odd length or non-hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
