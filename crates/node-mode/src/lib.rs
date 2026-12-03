//! OP-1 (#294; blueprint Section 1, Operating Modes): every node runs in exactly one mode.
//!
//! ```text
//!   signed configuration ─► verify (P-256, the mode key) ─► OPERATIONAL or TRAINING, or refuse to start
//!
//!   OPERATIONAL  live sensor feeds. A report marked simulated (ASTERIX SIM) is refused,
//!                counted and raised as a Caution; it never reaches a track.
//!   TRAINING     simulated feeds. Every track and console is marked TRAINING.
//!   never mixed  each mode has its own track-link keys (`nad-link-…` / `nad-train-link-…`).
//!                An operational core never loads a training key, so a training node can
//!                never be opened there (Product Owner, 2026-11-29: "never connect").
//! ```
//!
//! The configuration file is JSON: `{"config": "<the signed JSON text>", "signature": "<hex>"}`.
//! The signed text itself is JSON with `node_id`, `mode`, `set_by` and `issued_utc`. The
//! signature is ECDSA P-256 over SHA-256 of exactly those bytes (DER or 64-byte fixed form).
//! Anything missing, unsigned, tampered, for another node or in an unknown mode is refused:
//! the node does not start (fail closed).

use std::fmt;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Operational,
    Training,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Operational => "OPERATIONAL",
            Mode::Training => "TRAINING",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "OPERATIONAL" => Some(Mode::Operational),
            "TRAINING" => Some(Mode::Training),
            _ => None,
        }
    }

    /// Prefix of this mode's track-link key labels. The two never overlap.
    pub fn link_key_prefix(self) -> &'static str {
        match self {
            Mode::Operational => "nad-link-",
            Mode::Training => "nad-train-link-",
        }
    }

    /// May a report with this SIM flag reach a track in this mode?
    pub fn admits(self, simulated: bool) -> bool {
        match self {
            Mode::Operational => !simulated,
            Mode::Training => true,
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A verified mode configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeConfig {
    pub node_id: String,
    pub mode: Mode,
    /// Who set it: the person who signed it off (recorded in the audit log).
    pub set_by: String,
    pub issued_utc: String,
}

/// Why a mode configuration was refused. The node does not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeError {
    /// No configuration, or no mode key, was given.
    Missing(String),
    /// The file or the signed text is not what it should be.
    Malformed(String),
    /// No signature, or one that does not verify with the mode key.
    BadSignature,
    /// Signed for a different node.
    OtherNode {
        configured: String,
        this_node: String,
    },
    /// A mode other than OPERATIONAL or TRAINING.
    UnknownMode(String),
    /// The mode key itself is not a P-256 public key.
    BadKey,
}

impl ModeError {
    pub fn code(&self) -> &'static str {
        match self {
            ModeError::Missing(_) => "MODE_CONFIG_MISSING",
            ModeError::Malformed(_) => "MODE_CONFIG_MALFORMED",
            ModeError::BadSignature => "MODE_CONFIG_BAD_SIGNATURE",
            ModeError::OtherNode { .. } => "MODE_CONFIG_OTHER_NODE",
            ModeError::UnknownMode(_) => "MODE_UNKNOWN",
            ModeError::BadKey => "MODE_KEY_INVALID",
        }
    }
}

impl fmt::Display for ModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModeError::Missing(what) => write!(f, "no mode configuration: {what}"),
            ModeError::Malformed(why) => write!(f, "mode configuration malformed: {why}"),
            ModeError::BadSignature => write!(f, "mode configuration signature does not verify"),
            ModeError::OtherNode {
                configured,
                this_node,
            } => write!(f, "mode configuration is for {configured}, not {this_node}"),
            ModeError::UnknownMode(m) => write!(f, "unknown mode {m:?}"),
            ModeError::BadKey => write!(f, "the mode key is not a P-256 public key"),
        }
    }
}

impl std::error::Error for ModeError {}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// The mode key from its SEC1 hex form.
pub fn mode_key(hex: &str) -> Result<VerifyingKey, ModeError> {
    let bytes = unhex(hex.trim()).ok_or(ModeError::BadKey)?;
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| ModeError::BadKey)
}

/// The signed text of a configuration file `{"config": "<text>", "signature": "<hex>"}`, once
/// its signature verifies with `key`. Only verified text is ever returned (RH-1 reuses this for
/// the site's ranked neighbours).
pub fn signed_text(file: &[u8], key: &VerifyingKey) -> Result<String, ModeError> {
    let v: Value =
        serde_json::from_slice(file).map_err(|e| ModeError::Malformed(format!("not JSON: {e}")))?;
    let text = v
        .get("config")
        .and_then(Value::as_str)
        .ok_or_else(|| ModeError::Malformed("no \"config\" text".into()))?;
    let sig_hex = v
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(ModeError::BadSignature)?;
    let sig_bytes = unhex(sig_hex).ok_or(ModeError::BadSignature)?;
    let sig = Signature::from_der(&sig_bytes)
        .or_else(|_| Signature::from_slice(&sig_bytes))
        .map_err(|_| ModeError::BadSignature)?;
    key.verify(text.as_bytes(), &sig)
        .map_err(|_| ModeError::BadSignature)?;
    Ok(text.to_string())
}

/// Verifies a configuration file's bytes for `node_id`, with the mode key `key`.
pub fn verify(file: &[u8], key: &VerifyingKey, node_id: &str) -> Result<ModeConfig, ModeError> {
    let text = signed_text(file, key)?;
    // Only a verified text is read.
    let c: Value = serde_json::from_str(&text)
        .map_err(|e| ModeError::Malformed(format!("signed text is not JSON: {e}")))?;
    let field = |k: &str| {
        c.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| ModeError::Malformed(format!("no {k}")))
    };
    let configured = field("node_id")?;
    if configured != node_id {
        return Err(ModeError::OtherNode {
            configured,
            this_node: node_id.to_string(),
        });
    }
    let mode_text = field("mode")?;
    let mode = Mode::parse(&mode_text).ok_or(ModeError::UnknownMode(mode_text))?;
    let set_by = field("set_by")?;
    if set_by.trim().is_empty() {
        return Err(ModeError::Malformed("set_by is empty".into()));
    }
    Ok(ModeConfig {
        node_id: configured,
        mode,
        set_by,
        issued_utc: field("issued_utc")?,
    })
}

/// Reads the configuration named by `config_path` and the key in `key_hex`, for `node_id`.
pub fn load(
    config_path: Option<&str>,
    key_hex: Option<&str>,
    node_id: &str,
) -> Result<ModeConfig, ModeError> {
    let path =
        config_path.ok_or_else(|| ModeError::Missing("no configuration file named".into()))?;
    let key = mode_key(key_hex.ok_or_else(|| ModeError::Missing("no mode key".into()))?)?;
    let file = std::fs::read(path).map_err(|e| ModeError::Missing(format!("{path}: {e}")))?;
    verify(&file, &key, node_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use serde_json::json;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn file(k: &SigningKey, text: &str) -> Vec<u8> {
        let s: Signature = k.sign(text.as_bytes());
        json!({"config": text, "signature": s.to_der().as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()})
            .to_string()
            .into_bytes()
    }

    fn text(node: &str, mode: &str) -> String {
        json!({"node_id": node, "mode": mode, "set_by": "ops.lee", "issued_utc": "2026-11-29T01:00:00Z"})
            .to_string()
    }

    #[test]
    fn a_signed_configuration_gives_its_mode() {
        let k = key(7);
        for (m, want) in [
            ("OPERATIONAL", Mode::Operational),
            ("TRAINING", Mode::Training),
        ] {
            let c = verify(&file(&k, &text("edge-a", m)), k.verifying_key(), "edge-a").unwrap();
            assert_eq!(c.mode, want);
            assert_eq!(c.set_by, "ops.lee");
        }
    }

    #[test]
    fn anything_unsigned_tampered_foreign_or_unknown_is_refused() {
        let k = key(7);
        let good = text("edge-a", "TRAINING");
        let vk = k.verifying_key();
        // Tampered after signing.
        let mut v: Value = serde_json::from_slice(&file(&k, &good)).unwrap();
        v["config"] = json!(good.replace("TRAINING", "OPERATIONAL"));
        assert_eq!(
            verify(v.to_string().as_bytes(), vk, "edge-a").unwrap_err(),
            ModeError::BadSignature
        );
        // Signed by another key.
        assert_eq!(
            verify(&file(&key(9), &good), vk, "edge-a").unwrap_err(),
            ModeError::BadSignature
        );
        // No signature at all.
        let unsigned = json!({"config": good}).to_string();
        assert_eq!(
            verify(unsigned.as_bytes(), vk, "edge-a").unwrap_err(),
            ModeError::BadSignature
        );
        // For another node.
        assert!(matches!(
            verify(&file(&k, &good), vk, "edge-b").unwrap_err(),
            ModeError::OtherNode { .. }
        ));
        // An unknown mode, properly signed.
        assert_eq!(
            verify(&file(&k, &text("edge-a", "MIXED")), vk, "edge-a").unwrap_err(),
            ModeError::UnknownMode("MIXED".into())
        );
        // Not JSON.
        assert_eq!(
            verify(b"OPERATIONAL", vk, "edge-a").unwrap_err().code(),
            "MODE_CONFIG_MALFORMED"
        );
        // Missing pieces.
        assert_eq!(
            load(None, Some("00"), "edge-a").unwrap_err().code(),
            "MODE_CONFIG_MISSING"
        );
        assert_eq!(
            load(Some("/nonexistent"), None, "edge-a")
                .unwrap_err()
                .code(),
            "MODE_CONFIG_MISSING"
        );
        assert_eq!(mode_key("zz").unwrap_err(), ModeError::BadKey);
    }

    #[test]
    fn operational_admits_only_live_reports_and_keys_never_overlap() {
        assert!(Mode::Operational.admits(false));
        assert!(!Mode::Operational.admits(true));
        assert!(Mode::Training.admits(true) && Mode::Training.admits(false));
        let (o, t) = (
            Mode::Operational.link_key_prefix(),
            Mode::Training.link_key_prefix(),
        );
        assert!(
            !o.starts_with(t) && !t.starts_with(o),
            "neither namespace contains the other"
        );
    }
}
