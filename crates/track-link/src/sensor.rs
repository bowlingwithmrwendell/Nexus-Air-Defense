//! FD-4 (#471; ADR-014): `sensor.health.v1` from the edge to the core on `nad.sensor.<edge>`,
//! sealed with the same N-4 link keys as the edge's tracks.
//!
//! ```text
//!  EDGE  body = sensor.health.v1 JSON ─► HMAC-SHA-384(body) ‖ body ─► AES-256-GCM
//!        AAD = "nad.sensor-envelope.v1" ‖ edge ‖ key id   (a track or batch payload can never
//!                                                            be read as sensor health, or back)
//!  CORE  subject = nad.sensor.<edge>?  envelope edge = subject edge?   ── no: EDGE_MISMATCH
//!        known edge and key? tag? HMAC? sensor.health.v1? edge inside = outside? ── no: refused
//!        message_id (UUIDv7) not too old, not from the future, not seen before ──── no: refused
//!        every refusal ─► security.audit.v1 DENY, counted
//! ```

use base64::Engine;
use nexus_keystore::KeyStore;
use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::Value;
use std::time::SystemTime;

use super::{aad_for, uuid_v7_ms, LinkKeys, Receiver, Refusal, SealError, B64};

/// The envelope name, also the first part of the AES-GCM associated data.
pub const SENSOR_ENVELOPE: &str = "nad.sensor-envelope.v1";
/// The message schema inside.
pub const SENSOR_SCHEMA: &str = "sensor.health.v1";
/// Its `schema_version`.
pub const SENSOR_SCHEMA_VERSION: &str = "1.0.0";
/// Length of the HMAC-SHA-384 tag at the start of the sealed payload.
const TAG: usize = 48;

/// Bus subject for an edge's sensor health: `nad.sensor.<edge id>`.
pub fn sensor_subject(edge_id: &str) -> String {
    format!("nad.sensor.{edge_id}")
}

/// Edge side: seals one `sensor.health.v1` message about this edge's sensor.
pub fn seal_sensor_health(
    store: &KeyStore,
    keys: &LinkKeys,
    message: &Value,
) -> Result<Value, SealError> {
    match message.get("edge_id").and_then(Value::as_str) {
        Some(id) if id == keys.edge_id => {}
        Some(id) => {
            return Err(SealError::NotOurTrack(format!(
                "sensor health edge_id is {id}"
            )))
        }
        None => {
            return Err(SealError::NotOurTrack(
                "sensor health has no edge_id".into(),
            ))
        }
    }
    let body = serde_json::to_vec(message)
        .map_err(|e| SealError::NotOurTrack(format!("sensor health not serialisable: {e}")))?;
    let tag = store.hmac_sha384(&keys.hmac, &body)?;
    let mut plain = Vec::with_capacity(TAG + body.len());
    plain.extend_from_slice(&tag);
    plain.extend_from_slice(&body);
    let sealed = store.aes_gcm_seal(
        &keys.aes,
        &aad_for(SENSOR_ENVELOPE, &keys.edge_id, &keys.key_id),
        &plain,
    )?;
    Ok(serde_json::json!({
        "envelope": SENSOR_ENVELOPE,
        "edge_id": keys.edge_id,
        "key_id": keys.key_id,
        "sealed": B64.encode(sealed),
    }))
}

/// The fields `sensor.health.v1` requires, from the embedded schema.
fn required() -> &'static [String] {
    static F: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    F.get_or_init(|| {
        nexus_schemas::schema(SENSOR_SCHEMA)
            .and_then(|s| {
                s["required"].as_array().map(|a| {
                    a.iter()
                        .filter_map(|f| f.as_str().map(str::to_string))
                        .collect()
                })
            })
            .expect("sensor.health.v1 is embedded with its required fields")
    })
}

fn audit(edge: &str, why: Refusal) -> Value {
    let actor = LoginRequest {
        principal: format!("edge:{edge}"),
        role: "EDGE_NODE".into(),
        local: false,
        device_fingerprint: edge.into(),
        source_ip: "bus".into(),
    };
    audit_event(
        &actor,
        "SENSOR_HEALTH_RECEIVE",
        SENSOR_SCHEMA,
        Decision::Deny,
        &[why.code()],
        "MESSAGE_DROPPED",
        SystemTime::now(),
    )
}

impl Receiver {
    /// Core side: opens one sensor-health envelope taken off `bus_subject`, with the N-4 checks.
    /// A refusal has already gone to `audit` as a `security.audit.v1` DENY and been counted.
    pub fn open_sensor_from(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        audit_sink: &mut dyn FnMut(Value),
    ) -> Result<Value, Refusal> {
        let mut claimed = String::from("unknown");
        let result = self.check_sensor(store, bus_subject, envelope, now_ms, &mut claimed);
        match &result {
            Ok(_) => self.accepted += 1,
            Err(why) => {
                *self.refused.entry(*why).or_default() += 1;
                audit_sink(audit(&claimed, *why));
            }
        }
        result
    }

    fn check_sensor(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        claimed: &mut String,
    ) -> Result<Value, Refusal> {
        use Refusal::*;
        let env: Value = serde_json::from_slice(envelope).map_err(|_| MalformedEnvelope)?;
        let field = |k: &str| env.get(k).and_then(Value::as_str);
        if field("envelope") != Some(SENSOR_ENVELOPE) {
            return Err(MalformedEnvelope);
        }
        let (Some(edge_id), Some(key_id), Some(sealed)) =
            (field("edge_id"), field("key_id"), field("sealed"))
        else {
            return Err(MalformedEnvelope);
        };
        if edge_id.len() <= 32 && edge_id.chars().all(|c| c.is_ascii_graphic()) {
            *claimed = edge_id.to_string();
        }
        // ADR-014: an edge posts only on its own subject.
        if bus_subject != sensor_subject(edge_id) {
            return Err(EdgeMismatch);
        }
        let keys = self.keys.get(edge_id).ok_or(UnknownEdge)?;
        let keys = keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or(UnknownKey)?
            .clone();
        let sealed = B64.decode(sealed).map_err(|_| MalformedEnvelope)?;
        let plain = store
            .aes_gcm_open(
                &keys.aes,
                &aad_for(SENSOR_ENVELOPE, edge_id, key_id),
                &sealed,
            )
            .map_err(|_| BadTag)?
            .ok_or(BadTag)?;
        if plain.len() <= TAG {
            return Err(MalformedMessage);
        }
        let (tag, body) = plain.split_at(TAG);
        if !store
            .hmac_sha384_verify(&keys.hmac, body, tag)
            .map_err(|_| BadSignature)?
        {
            return Err(BadSignature);
        }
        let msg: Value = serde_json::from_slice(body).map_err(|_| MalformedMessage)?;
        let obj = msg.as_object().ok_or(MalformedMessage)?;
        if msg["schema_version"] != SENSOR_SCHEMA_VERSION
            || required().iter().any(|f| !obj.contains_key(f))
        {
            return Err(MalformedMessage);
        }
        if msg["edge_id"].as_str() != Some(edge_id) {
            return Err(EdgeMismatch);
        }
        let id = msg["message_id"]
            .as_str()
            .ok_or(MalformedMessage)?
            .to_string();
        let at = uuid_v7_ms(&id).ok_or(MalformedMessage)?;
        if at > now_ms.saturating_add(self.max_skew_ms) {
            return Err(FromFuture);
        }
        let oldest = now_ms.saturating_sub(self.max_age_ms);
        if at < oldest {
            return Err(TooOld);
        }
        let seen = self.seen.entry(edge_id.to_string()).or_default();
        seen.prune(oldest);
        if !seen.ids.insert(id.clone()) {
            return Err(Replayed);
        }
        seen.by_time.insert((at, id));
        Ok(msg)
    }
}
