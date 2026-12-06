//! Signing keys in a PKCS#11 key store — **never in a file, never in memory** (E-2, #59).
//!
//! ADR-003: SoftHSM2 stands in for the HSM in development and CI; the same code runs on a
//! YubiHSM 2 later by pointing [`KeyStoreConfig::module`] at its PKCS#11 library.
//!
//! ```text
//!   service ──open(PIN)──► KeyStore ──PKCS#11──► SoftHSM2 / YubiHSM
//!                            │                      └─ private key: sensitive, non-exportable
//!                            ├─ sign(message)  → signature (key never leaves the store)
//!                            └─ verify(message, signature)
//! ```
//!
//! Rules this crate keeps:
//!
//! * **No fallback.** If the key store cannot be loaded or reached, every call fails with a
//!   [`KeyStoreError`]. There is no code path that reads a key from a file or holds one in
//!   memory, so there is nothing to fall back to.
//! * **PIN from the environment only** (CI secret `SOFTHSM_USER_PIN`), never in code or config.
//! * **Wrong PIN** → refused, and a `security.audit.v1` event is handed to the caller's sink.
//! * **No token** (removed, or never fitted) → refused and audited the same way (HZ-5, #384).
//!   [`KeyStoreError::code`] gives callers a fixed reason code that carries nothing secret.
//! * Keys are generated *inside* the store as sensitive and non-extractable. No function here
//!   returns private or secret key material.
//!
//! N-4 (#206) adds two **shared secret** key kinds for track messages, used by both ends:
//!
//! ```text
//!   SecretKey (HMAC, 384-bit)   hmac_sha384(msg) → 48-byte tag      hmac_sha384_verify(msg, tag)
//!   SecretKey (AES, 256-bit)    aes_gcm_seal(aad, plain) → nonce ‖ ciphertext ‖ 16-byte tag
//!                               aes_gcm_open(aad, sealed) → Some(plain) | None (tag bad)
//! ```
//!
//! The nonce is 96 bits from the key store's own random generator, so nothing here needs a
//! random-number library. How the same secret gets into both the edge's and the core's store is
//! ADR-008 (key ceremony); in CI both sides share one SoftHSM token.
//!
//! Example:
//!
//! ```no_run
//! use nexus_keystore::{KeyStore, KeyStoreConfig, pin_from_env};
//! let cfg = KeyStoreConfig::from_env().unwrap();          // NAD_PKCS11_MODULE, NAD_TOKEN_LABEL
//! let pin = pin_from_env("SOFTHSM_USER_PIN").unwrap();
//! let store = KeyStore::open(&cfg, &pin, "edge-01", &mut |event| println!("{event}")).unwrap();
//! let key = store.generate_signing_key("edge-01-signing").unwrap();
//! let sig = store.sign(&key, b"grant: operator-01, 900 s").unwrap();
//! assert!(store.verify(&key, b"grant: operator-01, 900 s", &sig).unwrap());
//! ```

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use cryptoki::types::AuthPin;

/// DER-encoded OID of the NIST P-256 curve (secp256r1), as PKCS#11 `CKA_EC_PARAMS`.
const P256_OID_DER: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// Why a key store operation failed. Every variant means "no signature": fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStoreError {
    /// The PKCS#11 library could not be loaded or initialised (key store down or missing).
    Unavailable(String),
    /// No token with the configured label.
    TokenNotFound(String),
    /// The PIN was refused. An audit event has been recorded.
    WrongPin,
    /// The token is locked after too many wrong PINs.
    PinLocked,
    /// No key with that label in the store.
    KeyNotFound(String),
    /// More than one key carries that label: which one is meant is unknown, so none is used.
    AmbiguousKey(String),
    /// A required setting is missing (module path, token label or PIN variable).
    NotConfigured(&'static str),
    /// Any other PKCS#11 failure.
    Pkcs11(String),
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "key store unavailable: {why}"),
            Self::TokenNotFound(label) => write!(f, "no key store token labelled {label:?}"),
            Self::WrongPin => write!(f, "key store PIN refused"),
            Self::PinLocked => write!(f, "key store PIN locked"),
            Self::KeyNotFound(label) => write!(f, "no key labelled {label:?} in the key store"),
            Self::AmbiguousKey(label) => {
                write!(f, "more than one key labelled {label:?} in the key store")
            }
            Self::NotConfigured(what) => write!(f, "key store not configured: {what} is not set"),
            Self::Pkcs11(why) => write!(f, "key store error: {why}"),
        }
    }
}

impl KeyStoreError {
    /// A short, fixed reason code for logs and alerts (HZ-5, #384). It names what failed and
    /// never carries the PIN or key material; [`fmt::Display`] adds only labels and PKCS#11
    /// return codes.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "KEYSTORE_UNAVAILABLE",
            Self::TokenNotFound(_) => "TOKEN_NOT_FOUND",
            Self::WrongPin => "WRONG_PIN",
            Self::PinLocked => "PIN_LOCKED",
            Self::KeyNotFound(_) => "KEY_NOT_FOUND",
            Self::AmbiguousKey(_) => "KEY_AMBIGUOUS",
            Self::NotConfigured(_) => "KEYSTORE_NOT_CONFIGURED",
            Self::Pkcs11(_) => "KEYSTORE_ERROR",
        }
    }
}

impl std::error::Error for KeyStoreError {}

impl From<Pkcs11Error> for KeyStoreError {
    fn from(e: Pkcs11Error) -> Self {
        Self::Pkcs11(e.to_string())
    }
}

/// Where the key store is: the PKCS#11 library and the token label. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStoreConfig {
    /// e.g. `/usr/lib/softhsm/libsofthsm2.so` (CI) or the YubiHSM PKCS#11 library.
    pub module: PathBuf,
    /// e.g. `nad-ci`.
    pub token_label: String,
}

impl KeyStoreConfig {
    /// Reads `NAD_PKCS11_MODULE` and `NAD_TOKEN_LABEL`.
    pub fn from_env() -> Result<Self, KeyStoreError> {
        let module = std::env::var_os("NAD_PKCS11_MODULE")
            .ok_or(KeyStoreError::NotConfigured("NAD_PKCS11_MODULE"))?;
        let token_label = std::env::var("NAD_TOKEN_LABEL")
            .map_err(|_| KeyStoreError::NotConfigured("NAD_TOKEN_LABEL"))?;
        Ok(Self {
            module: module.into(),
            token_label,
        })
    }
}

/// Reads the user PIN from an environment variable (in CI: the `SOFTHSM_USER_PIN` secret).
pub fn pin_from_env(var: &'static str) -> Result<AuthPin, KeyStoreError> {
    match std::env::var(var) {
        Ok(pin) if !pin.is_empty() => Ok(AuthPin::from(pin)),
        _ => Err(KeyStoreError::NotConfigured(var)),
    }
}

/// A signing key inside the store. Only a handle and its label: no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    pub label: String,
    private: ObjectHandle,
    public: ObjectHandle,
}

/// Which shared secret key this is. Each kind can do only its own job (PKCS#11 attributes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// HMAC-SHA-384 key, 48 bytes: `CKA_SIGN` and `CKA_VERIFY` only.
    Hmac,
    /// AES-256 key, 32 bytes: `CKA_ENCRYPT` and `CKA_DECRYPT` only.
    Aes,
}

/// A shared secret key inside the store. Only a handle, label and kind: no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKey {
    pub label: String,
    pub kind: SecretKind,
    handle: ObjectHandle,
}

/// AES-GCM nonce length in bytes (96 bits, the NIST SP 800-38D recommended size).
pub const GCM_NONCE_LEN: usize = 12;
/// AES-GCM tag length in bytes (128 bits).
pub const GCM_TAG_LEN: usize = 16;
/// HMAC-SHA-384 tag length in bytes.
pub const HMAC_SHA384_LEN: usize = 48;

/// An open, logged-in session on the key store.
pub struct KeyStore {
    _ctx: Arc<Pkcs11>,
    session: Session,
    token_label: String,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("token_label", &self.token_label)
            .finish_non_exhaustive()
    }
}

impl KeyStore {
    /// Opens the token and logs in. `node` names who is opening it in the audit event.
    ///
    /// A wrong PIN is refused and a `security.audit.v1` event goes to `audit`. If the key store
    /// is unavailable, an event goes to `audit` too and the call fails: no fallback.
    pub fn open(
        cfg: &KeyStoreConfig,
        pin: &AuthPin,
        node: &str,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Self, KeyStoreError> {
        let ctx = match context(&cfg.module) {
            Ok(ctx) => ctx,
            Err(e) => {
                audit(keystore_event(
                    node,
                    &cfg.token_label,
                    "KEYSTORE_UNAVAILABLE",
                    "SIGNING_REFUSED_FAIL_CLOSED",
                ));
                return Err(e);
            }
        };
        // HZ-5 (#384): no token with this label is a key store that was removed or never
        // fitted. Refused and audited like an unavailable library: no fallback.
        let slot = match find_slot(&ctx, &cfg.token_label) {
            Ok(slot) => slot,
            Err(e) => {
                audit(keystore_event(
                    node,
                    &cfg.token_label,
                    e.code(),
                    "SIGNING_REFUSED_FAIL_CLOSED",
                ));
                return Err(e);
            }
        };
        let session = ctx.open_rw_session(slot)?;
        // PKCS#11 login is per token for the whole process, not per session. If another
        // KeyStore in this process is already logged in, "already logged in" would let ANY PIN
        // through. So never accept it: log out and log in again with the PIN given here.
        // A wrong PIN then logs out every user of this token in the process (fail closed).
        let mut result = session.login(UserType::User, Some(pin));
        if let Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) = result {
            session.logout()?;
            result = session.login(UserType::User, Some(pin));
        }
        match result {
            Ok(()) => {}
            Err(Pkcs11Error::Pkcs11(RvError::PinIncorrect, _)) => {
                audit(keystore_event(
                    node,
                    &cfg.token_label,
                    "WRONG_PIN",
                    "SIGNING_REFUSED",
                ));
                return Err(KeyStoreError::WrongPin);
            }
            Err(Pkcs11Error::Pkcs11(RvError::PinLocked, _)) => {
                audit(keystore_event(
                    node,
                    &cfg.token_label,
                    "PIN_LOCKED",
                    "SIGNING_REFUSED",
                ));
                return Err(KeyStoreError::PinLocked);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(Self {
            _ctx: ctx,
            session,
            token_label: cfg.token_label.clone(),
        })
    }

    /// Generates a P-256 signing key **inside** the store: sensitive, non-extractable,
    /// kept on the token. The private key never exists outside the store.
    pub fn generate_signing_key(&self, label: &str) -> Result<SigningKey, KeyStoreError> {
        let id = label.as_bytes().to_vec();
        let public_template = [
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::EcParams(P256_OID_DER.to_vec()),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.clone()),
        ];
        let private_template = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id),
        ];
        let (public, private) = self.session.generate_key_pair(
            &Mechanism::EccKeyPairGen,
            &public_template,
            &private_template,
        )?;
        Ok(SigningKey {
            label: label.to_string(),
            private,
            public,
        })
    }

    /// Finds an existing signing key by label.
    pub fn signing_key(&self, label: &str) -> Result<SigningKey, KeyStoreError> {
        let find = |class| {
            self.session.find_objects(&[
                Attribute::Class(class),
                Attribute::KeyType(KeyType::EC),
                Attribute::Label(label.as_bytes().to_vec()),
            ])
        };
        let private = find(ObjectClass::PRIVATE_KEY)?;
        let public = find(ObjectClass::PUBLIC_KEY)?;
        match (private.first(), public.first()) {
            (Some(&private), Some(&public)) => Ok(SigningKey {
                label: label.to_string(),
                private,
                public,
            }),
            _ => Err(KeyStoreError::KeyNotFound(label.to_string())),
        }
    }

    /// Signs SHA-256(`message`) inside the store. Returns the 64-byte `r || s` signature.
    pub fn sign(&self, key: &SigningKey, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let digest = Sha256::digest(message);
        Ok(self.session.sign(&Mechanism::Ecdsa, key.private, &digest)?)
    }

    /// Checks a signature made by [`KeyStore::sign`]. `Ok(false)` means "does not match".
    pub fn verify(
        &self,
        key: &SigningKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, KeyStoreError> {
        let digest = Sha256::digest(message);
        match self
            .session
            .verify(&Mechanism::Ecdsa, key.public, &digest, signature)
        {
            Ok(()) => Ok(true),
            Err(Pkcs11Error::Pkcs11(RvError::SignatureInvalid | RvError::SignatureLenRange, _)) => {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The public key as an uncompressed EC point (DER OCTET STRING), for verifiers elsewhere.
    pub fn public_key(&self, key: &SigningKey) -> Result<Vec<u8>, KeyStoreError> {
        let attrs = self
            .session
            .get_attributes(key.public, &[AttributeType::EcPoint])?;
        attrs
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcPoint(p) => Some(p),
                _ => None,
            })
            .ok_or_else(|| KeyStoreError::Pkcs11("public key has no EC point".into()))
    }

    /// Removes a key pair from the store (used by tests to clean up).
    pub fn destroy(&self, key: SigningKey) -> Result<(), KeyStoreError> {
        self.session.destroy_object(key.private)?;
        self.session.destroy_object(key.public)?;
        Ok(())
    }

    /// Generates a shared secret key **inside** the store: sensitive, non-extractable, kept on
    /// the token, and usable only for its own kind of operation.
    pub fn generate_secret_key(
        &self,
        label: &str,
        kind: SecretKind,
    ) -> Result<SecretKey, KeyStoreError> {
        let mut template = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(label.as_bytes().to_vec()),
        ];
        let mechanism = match kind {
            SecretKind::Hmac => {
                template.extend([
                    Attribute::ValueLen((HMAC_SHA384_LEN as u64).into()),
                    Attribute::Sign(true),
                    Attribute::Verify(true),
                    Attribute::Encrypt(false),
                    Attribute::Decrypt(false),
                ]);
                Mechanism::GenericSecretKeyGen
            }
            SecretKind::Aes => {
                template.extend([
                    Attribute::ValueLen(32u64.into()),
                    Attribute::Encrypt(true),
                    Attribute::Decrypt(true),
                    Attribute::Sign(false),
                    Attribute::Verify(false),
                ]);
                Mechanism::AesKeyGen
            }
        };
        let handle = self.session.generate_key(&mechanism, &template)?;
        Ok(SecretKey {
            label: label.to_string(),
            kind,
            handle,
        })
    }

    /// Finds an existing shared secret key by label and kind.
    pub fn secret_key(&self, label: &str, kind: SecretKind) -> Result<SecretKey, KeyStoreError> {
        let key_type = match kind {
            SecretKind::Hmac => KeyType::GENERIC_SECRET,
            SecretKind::Aes => KeyType::AES,
        };
        let found = self.session.find_objects(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(key_type),
            Attribute::Label(label.as_bytes().to_vec()),
        ])?;
        if found.len() > 1 {
            // N-5: picking "the first" could pick a different key after a restart, and data
            // sealed with the other would then read as nothing. Fail closed instead.
            return Err(KeyStoreError::AmbiguousKey(label.to_string()));
        }
        match found.first() {
            Some(&handle) => Ok(SecretKey {
                label: label.to_string(),
                kind,
                handle,
            }),
            None => Err(KeyStoreError::KeyNotFound(label.to_string())),
        }
    }

    fn require(key: &SecretKey, kind: SecretKind) -> Result<(), KeyStoreError> {
        if key.kind == kind {
            Ok(())
        } else {
            Err(KeyStoreError::Pkcs11(format!(
                "key {:?} is {:?}, not {kind:?}",
                key.label, key.kind
            )))
        }
    }

    /// HMAC-SHA-384 of `message`, computed inside the store. Returns the 48-byte tag.
    pub fn hmac_sha384(&self, key: &SecretKey, message: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        Self::require(key, SecretKind::Hmac)?;
        Ok(self
            .session
            .sign(&Mechanism::Sha384Hmac, key.handle, message)?)
    }

    /// Checks an HMAC-SHA-384 tag inside the store (constant time there). `Ok(false)` = mismatch.
    pub fn hmac_sha384_verify(
        &self,
        key: &SecretKey,
        message: &[u8],
        tag: &[u8],
    ) -> Result<bool, KeyStoreError> {
        Self::require(key, SecretKind::Hmac)?;
        if tag.len() != HMAC_SHA384_LEN {
            return Ok(false);
        }
        match self
            .session
            .verify(&Mechanism::Sha384Hmac, key.handle, message, tag)
        {
            Ok(()) => Ok(true),
            Err(Pkcs11Error::Pkcs11(RvError::SignatureInvalid | RvError::SignatureLenRange, _)) => {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// `n` random bytes from the key store's generator.
    pub fn random(&self, n: usize) -> Result<Vec<u8>, KeyStoreError> {
        let mut out = vec![0u8; n];
        self.session.generate_random_slice(&mut out)?;
        Ok(out)
    }

    /// AES-256-GCM encryption inside the store with a fresh random 96-bit nonce.
    /// Returns `nonce ‖ ciphertext ‖ tag`. `aad` is authenticated but not encrypted.
    pub fn aes_gcm_seal(
        &self,
        key: &SecretKey,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        Self::require(key, SecretKind::Aes)?;
        let mut nonce = self.random(GCM_NONCE_LEN)?;
        let params = GcmParams::new(&mut nonce, aad, ((GCM_TAG_LEN * 8) as u64).into())?;
        let sealed = self
            .session
            .encrypt(&Mechanism::AesGcm(params), key.handle, plaintext)?;
        let mut out = nonce;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Opens what [`KeyStore::aes_gcm_seal`] made. `Ok(None)` means the tag did not match: the
    /// ciphertext, nonce, AAD or key is wrong, and **no** plaintext is returned.
    pub fn aes_gcm_open(
        &self,
        key: &SecretKey,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Option<Vec<u8>>, KeyStoreError> {
        Self::require(key, SecretKind::Aes)?;
        if sealed.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
            return Ok(None);
        }
        let (nonce, body) = sealed.split_at(GCM_NONCE_LEN);
        let mut nonce = nonce.to_vec();
        let params = GcmParams::new(&mut nonce, aad, ((GCM_TAG_LEN * 8) as u64).into())?;
        match self
            .session
            .decrypt(&Mechanism::AesGcm(params), key.handle, body)
        {
            Ok(plain) => Ok(Some(plain)),
            // The standard says a bad tag is CKR_ENCRYPTED_DATA_INVALID. SoftHSM 2.6.1 reports it
            // as CKR_GENERAL_ERROR instead (checked in the tests). Either way no plaintext comes
            // back; a genuine store fault reported this way is refused too (fail closed), only
            // under the "tag bad" reason. ADR-008 lists checking the YubiHSM's code.
            Err(Pkcs11Error::Pkcs11(
                RvError::EncryptedDataInvalid
                | RvError::EncryptedDataLenRange
                | RvError::SignatureInvalid
                | RvError::GeneralError,
                _,
            )) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Removes a shared secret key from the store (tests, and key rotation later).
    pub fn destroy_secret(&self, key: SecretKey) -> Result<(), KeyStoreError> {
        self.session.destroy_object(key.handle)?;
        Ok(())
    }

    /// The secret key handle, for tests that prove the store refuses to export it.
    #[doc(hidden)]
    pub fn secret_handle_for_tests(key: &SecretKey) -> ObjectHandle {
        key.handle
    }

    /// The raw session, for tests that must prove what the store **refuses** to do
    /// (e.g. export a private key). Not for normal use.
    #[doc(hidden)]
    pub fn session_for_tests(&self) -> &Session {
        &self.session
    }

    /// The private key handle, for the same refusal tests.
    #[doc(hidden)]
    pub fn private_handle_for_tests(key: &SigningKey) -> ObjectHandle {
        key.private
    }
}

/// One initialised PKCS#11 library per module path, per process (PKCS#11 allows only one).
fn context(module: &Path) -> Result<Arc<Pkcs11>, KeyStoreError> {
    static CONTEXTS: OnceLock<Mutex<HashMap<PathBuf, Arc<Pkcs11>>>> = OnceLock::new();
    let mut map = CONTEXTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(ctx) = map.get(module) {
        return Ok(Arc::clone(ctx));
    }
    if !module.is_file() {
        return Err(KeyStoreError::Unavailable(format!(
            "PKCS#11 library {} not found",
            module.display()
        )));
    }
    let ctx = Pkcs11::new(module).map_err(|e| KeyStoreError::Unavailable(e.to_string()))?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => return Err(KeyStoreError::Unavailable(e.to_string())),
    }
    let ctx = Arc::new(ctx);
    map.insert(module.to_path_buf(), Arc::clone(&ctx));
    Ok(ctx)
}

fn find_slot(ctx: &Pkcs11, label: &str) -> Result<cryptoki::slot::Slot, KeyStoreError> {
    for slot in ctx.get_slots_with_token()? {
        if ctx.get_token_info(slot)?.label().trim_end() == label {
            return Ok(slot);
        }
    }
    Err(KeyStoreError::TokenNotFound(label.to_string()))
}

/// `security.audit.v1` event for a refused key store access (blueprint 3.3).
fn keystore_event(node: &str, token: &str, indicator: &str, response: &str) -> Value {
    let actor = LoginRequest {
        principal: format!("service:{node}"),
        role: "KEYSTORE_CLIENT".into(),
        local: true,
        device_fingerprint: node.into(),
        source_ip: "local".into(),
    };
    audit_event(
        &actor,
        "KEYSTORE_LOGIN",
        &format!("pkcs11-token/{token}"),
        Decision::Deny,
        &[indicator],
        response,
        SystemTime::now(),
    )
}
