//! E-2 (#59) acceptance tests against a real SoftHSM2 token.
//!
//! Needs `NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL` and `SOFTHSM_USER_PIN` (CI sets all three; the
//! PIN comes from the repository secret). Locally without them, the token tests print a skip
//! line. **In CI (`CI=true`) a missing setting is a failure, never a silent skip.**
//!
//! The fail-closed tests (#80, key store unavailable) need no SoftHSM2 and always run.

use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use nexus_keystore::{pin_from_env, AuthPin, KeyStore, KeyStoreConfig, KeyStoreError, SecretKind};
use serde_json::Value;

/// Token tests run one at a time: PKCS#11 login is shared by the whole test process, and the
/// wrong-PIN test deliberately logs everyone out.
static TOKEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn token() -> Option<(std::sync::MutexGuard<'static, ()>, KeyStoreConfig, AuthPin)> {
    let guard = TOKEN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    token_settings().map(|(cfg, pin)| (guard, cfg, pin))
}

fn token_settings() -> Option<(KeyStoreConfig, AuthPin)> {
    match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(cfg), Ok(pin)) => Some((cfg, pin)),
        (cfg, pin) => {
            let why = cfg.err().or(pin.err()).unwrap();
            if std::env::var_os("CI").is_some() {
                panic!("CI must run the SoftHSM2 tests: {why}");
            }
            eprintln!("skipping SoftHSM2 test locally: {why}");
            None
        }
    }
}

fn open(cfg: &KeyStoreConfig, pin: &AuthPin) -> KeyStore {
    KeyStore::open(cfg, pin, "test-node", &mut |e| {
        panic!("unexpected audit event: {e}")
    })
    .expect("open key store")
}

fn unique(label: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{label}-{n}")
}

/// Required fields and allowed values of `security.audit.v1`, read from the one schema file.
fn assert_matches_audit_schema(event: &Value) {
    let schema: Value = nexus_schemas::schema("security.audit.v1").unwrap();
    let props = schema["properties"].as_object().unwrap();
    for field in schema["required"].as_array().unwrap() {
        assert!(
            event.get(field.as_str().unwrap()).is_some(),
            "missing {field}"
        );
    }
    for key in event.as_object().unwrap().keys() {
        assert!(props.contains_key(key), "field {key} not in schema");
    }
    let decisions = schema["properties"]["decision"]["enum"].as_array().unwrap();
    assert!(decisions.contains(&event["decision"]));
}

// ---- #79: generate a non-exportable key, sign and verify ----

#[test]
fn generates_a_key_in_the_store_signs_and_verifies() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let key = store.generate_signing_key(&unique("e2-sign")).unwrap();

    let msg = b"grant: operator-01, 900 s";
    let sig = store.sign(&key, msg).unwrap();
    assert_eq!(sig.len(), 64, "P-256 r||s signature");
    assert!(store.verify(&key, msg, &sig).unwrap());
    assert!(!store
        .verify(&key, b"grant: operator-01, 9000 s", &sig)
        .unwrap());

    let found = store.signing_key(&key.label).unwrap();
    assert!(store.verify(&found, msg, &sig).unwrap());
    assert!(!store.public_key(&key).unwrap().is_empty());
    store.destroy(key).unwrap();
}

#[test]
fn a_second_open_in_the_same_process_works() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let a = open(&cfg, &pin);
    let b = open(&cfg, &pin);
    let key = a.generate_signing_key(&unique("e2-two")).unwrap();
    let sig = a.sign(&key, b"x").unwrap();
    assert!(b
        .verify(&b.signing_key(&key.label).unwrap(), b"x", &sig)
        .unwrap());
    a.destroy(key).unwrap();
}

// ---- #81: the private key cannot be exported ----

#[test]
fn private_key_cannot_be_exported() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let key = store.generate_signing_key(&unique("e2-export")).unwrap();
    let session = store.session_for_tests();
    let private = KeyStore::private_handle_for_tests(&key);

    // 1. The store marks it sensitive and non-extractable.
    let flags = session
        .get_attributes(
            private,
            &[AttributeType::Sensitive, AttributeType::Extractable],
        )
        .unwrap();
    assert!(flags.contains(&Attribute::Sensitive(true)), "{flags:?}");
    assert!(flags.contains(&Attribute::Extractable(false)), "{flags:?}");

    // 2. Reading the private value is refused (error, or the value is withheld).
    match session.get_attributes(private, &[AttributeType::Value]) {
        Err(_) => {}
        Ok(attrs) => assert!(
            !attrs.iter().any(|a| matches!(a, Attribute::Value(_))),
            "private key value was returned"
        ),
    }

    // 3. Wrapping (encrypting it out under another key) is refused.
    let wrapping_key = session
        .generate_key(
            &Mechanism::AesKeyGen,
            &[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(KeyType::AES),
                Attribute::ValueLen(32.into()),
                Attribute::Token(false),
                Attribute::Wrap(true),
            ],
        )
        .unwrap();
    let mut iv = [0u8; 12];
    let gcm = GcmParams::new(&mut iv, &[], 128.into()).unwrap();
    let wrapped = session.wrap_key(&Mechanism::AesGcm(gcm), wrapping_key, private);
    assert!(wrapped.is_err(), "private key was wrapped out of the store");
    let wrapped_kw = session.wrap_key(&Mechanism::AesKeyWrapPad, wrapping_key, private);
    assert!(
        wrapped_kw.is_err(),
        "private key was wrapped out of the store"
    );

    // 4. It cannot be switched back to extractable.
    assert!(session
        .update_attributes(private, &[Attribute::Extractable(true)])
        .is_err());
    assert!(session
        .update_attributes(private, &[Attribute::Sensitive(false)])
        .is_err());

    session.destroy_object(wrapping_key).unwrap();
    store.destroy(key).unwrap();
}

// ---- #80: fail closed ----

#[test]
fn key_store_unavailable_fails_with_an_error_and_is_logged() {
    // No SoftHSM2 needed: point at a library that does not exist.
    let cfg = KeyStoreConfig {
        module: "/nonexistent/libsofthsm2.so".into(),
        token_label: "nad-ci".into(),
    };
    let mut events = Vec::new();
    let got = KeyStore::open(
        &cfg,
        &AuthPin::from("irrelevant".to_string()),
        "edge-01",
        &mut |e| events.push(e),
    );
    assert!(matches!(got, Err(KeyStoreError::Unavailable(_))), "{got:?}");
    // There is no KeyStore value, so nothing can be signed: no fallback exists.
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["threat_indicators"][0], "KEYSTORE_UNAVAILABLE");
    assert_eq!(events[0]["decision"], "DENY");
    assert_matches_audit_schema(&events[0]);
}

#[test]
fn missing_configuration_is_an_error_not_a_default() {
    std::env::remove_var("NAD_TEST_UNSET_PIN");
    assert_eq!(
        pin_from_env("NAD_TEST_UNSET_PIN").err(),
        Some(KeyStoreError::NotConfigured("NAD_TEST_UNSET_PIN"))
    );
}

#[test]
fn wrong_pin_is_refused_and_logged_in_security_audit() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let wrong = AuthPin::from("definitely-not-the-pin".to_string());
    let mut events = Vec::new();
    let got = KeyStore::open(&cfg, &wrong, "edge-01", &mut |e| events.push(e));
    assert_eq!(got.err(), Some(KeyStoreError::WrongPin));
    assert_eq!(events.len(), 1, "exactly one audit event");
    let e = &events[0];
    assert_matches_audit_schema(e);
    assert_eq!(e["action"], "KEYSTORE_LOGIN");
    assert_eq!(e["decision"], "DENY");
    assert_eq!(e["threat_indicators"][0], "WRONG_PIN");
    assert_eq!(e["automated_response_taken"], "SIGNING_REFUSED");
    assert_eq!(e["resource"], format!("pkcs11-token/{}", cfg.token_label));
    // The event never carries the PIN that was tried.
    assert!(!e.to_string().contains("definitely-not-the-pin"));
    drop(pin);
}

#[test]
fn wrong_pin_is_refused_even_while_another_session_is_logged_in() {
    // Regression: PKCS#11 login is per process. A second open with a wrong PIN must not
    // ride on the first session's login, and it must log the first one out (fail closed).
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let first = open(&cfg, &pin);
    let key = first.generate_signing_key(&unique("e2-ride")).unwrap();
    let wrong = AuthPin::from("definitely-not-the-pin".to_string());
    let mut events = Vec::new();
    let got = KeyStore::open(&cfg, &wrong, "edge-01", &mut |e| events.push(e));
    assert_eq!(got.err(), Some(KeyStoreError::WrongPin));
    assert_eq!(events.len(), 1);
    assert!(
        first.sign(&key, b"after a wrong PIN").is_err(),
        "a wrong PIN must log out every user of the token"
    );
    let again = open(&cfg, &pin);
    again
        .destroy(again.signing_key(&key.label).unwrap())
        .unwrap();
}

#[test]
fn unknown_token_label_is_refused() {
    let Some((_lock, mut cfg, pin)) = token() else {
        return;
    };
    cfg.token_label = "no-such-token".into();
    let mut events = Vec::new();
    let got = KeyStore::open(&cfg, &pin, "edge-01", &mut |e| events.push(e));
    assert_eq!(
        got.err(),
        Some(KeyStoreError::TokenNotFound("no-such-token".into()))
    );
    // HZ-5 (#384): a removed key store is audited, like an unavailable one.
    assert_eq!(events.len(), 1, "exactly one audit event");
    assert_matches_audit_schema(&events[0]);
    assert_eq!(events[0]["decision"], "DENY");
    assert_eq!(events[0]["threat_indicators"][0], "TOKEN_NOT_FOUND");
    assert_eq!(
        events[0]["automated_response_taken"],
        "SIGNING_REFUSED_FAIL_CLOSED"
    );
}

// ---- HZ-5 (#384): a key store that fails while in use ----

#[test]
fn a_store_that_fails_in_use_refuses_everything_and_says_nothing_secret() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let hmac = store
        .generate_secret_key(&unique("hz5-hmac"), SecretKind::Hmac)
        .unwrap();
    let aes = store
        .generate_secret_key(&unique("hz5-aes"), SecretKind::Aes)
        .unwrap();
    let sign = store.generate_signing_key(&unique("hz5-sign")).unwrap();
    let tag = store.hmac_sha384(&hmac, b"before").unwrap();
    // The token is locked under the process (logged out): every key handle stops working.
    store.session_for_tests().logout().unwrap();
    let errors = [
        store.hmac_sha384(&hmac, b"after").err(),
        store.hmac_sha384_verify(&hmac, b"before", &tag).err(),
        store.aes_gcm_seal(&aes, b"aad", b"plain").err(),
        store.sign(&sign, b"after").err(),
    ];
    let pin_text = std::env::var("SOFTHSM_USER_PIN").unwrap();
    for e in errors {
        // An error, never a result made some other way (no fallback key exists to make one).
        let e = e.expect("a failed key store must refuse, not answer");
        assert_eq!(e.code(), "KEYSTORE_ERROR");
        assert!(!e.to_string().contains(&pin_text), "an error names the PIN");
    }
    // Clean up through a fresh login (the shared test token keeps no test keys).
    let again = open(&cfg, &pin);
    again
        .destroy_secret(again.secret_key(&hmac.label, SecretKind::Hmac).unwrap())
        .unwrap();
    again
        .destroy_secret(again.secret_key(&aes.label, SecretKind::Aes).unwrap())
        .unwrap();
    again
        .destroy(again.signing_key(&sign.label).unwrap())
        .unwrap();
}

#[test]
fn error_codes_are_fixed_words() {
    let all = [
        KeyStoreError::Unavailable("x".into()),
        KeyStoreError::TokenNotFound("x".into()),
        KeyStoreError::WrongPin,
        KeyStoreError::PinLocked,
        KeyStoreError::KeyNotFound("x".into()),
        KeyStoreError::AmbiguousKey("x".into()),
        KeyStoreError::NotConfigured("X"),
        KeyStoreError::Pkcs11("x".into()),
    ];
    let codes: std::collections::BTreeSet<_> = all.iter().map(KeyStoreError::code).collect();
    assert_eq!(codes.len(), all.len(), "one code per kind of failure");
    assert!(codes
        .iter()
        .all(|c| c.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_')));
}

// ---- N-4 (#206): shared secret keys for track messages ----

#[test]
fn hmac_sha384_in_the_store_matches_only_the_same_message_and_key() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let key = store
        .generate_secret_key(&unique("n4-hmac"), SecretKind::Hmac)
        .unwrap();
    let other = store
        .generate_secret_key(&unique("n4-hmac-other"), SecretKind::Hmac)
        .unwrap();
    let tag = store.hmac_sha384(&key, b"track 1").unwrap();
    assert_eq!(tag.len(), 48);
    assert_eq!(
        tag,
        store.hmac_sha384(&key, b"track 1").unwrap(),
        "HMAC is deterministic"
    );
    assert!(store.hmac_sha384_verify(&key, b"track 1", &tag).unwrap());
    assert!(!store.hmac_sha384_verify(&key, b"track 2", &tag).unwrap());
    assert!(!store.hmac_sha384_verify(&other, b"track 1", &tag).unwrap());
    let mut flipped = tag.clone();
    flipped[47] ^= 1;
    assert!(!store
        .hmac_sha384_verify(&key, b"track 1", &flipped)
        .unwrap());
    assert!(!store
        .hmac_sha384_verify(&key, b"track 1", &tag[..32])
        .unwrap());
    // Found again by label after a fresh lookup.
    let again = store.secret_key(&key.label, SecretKind::Hmac).unwrap();
    assert!(store.hmac_sha384_verify(&again, b"track 1", &tag).unwrap());
    store.destroy_secret(key).unwrap();
    store.destroy_secret(other).unwrap();
}

#[test]
fn aes_256_gcm_round_trips_and_refuses_any_change() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let key = store
        .generate_secret_key(&unique("n4-aes"), SecretKind::Aes)
        .unwrap();
    let other = store
        .generate_secret_key(&unique("n4-aes-other"), SecretKind::Aes)
        .unwrap();
    let plain = b"{\"track_id\":\"TRK-1\"}";
    let a = store.aes_gcm_seal(&key, b"edge-1", plain).unwrap();
    let b = store.aes_gcm_seal(&key, b"edge-1", plain).unwrap();
    assert_eq!(a.len(), 12 + plain.len() + 16);
    assert_ne!(a[..12], b[..12], "a fresh nonce every time");
    assert!(
        !a.windows(plain.len()).any(|w| w == plain),
        "plaintext visible"
    );
    assert_eq!(
        store.aes_gcm_open(&key, b"edge-1", &a).unwrap().as_deref(),
        Some(&plain[..])
    );

    // Every single-byte change anywhere (nonce, ciphertext, tag) is refused.
    for i in 0..a.len() {
        let mut bad = a.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            store.aes_gcm_open(&key, b"edge-1", &bad).unwrap(),
            None,
            "byte {i}"
        );
    }
    assert_eq!(
        store.aes_gcm_open(&key, b"edge-2", &a).unwrap(),
        None,
        "wrong AAD"
    );
    assert_eq!(
        store.aes_gcm_open(&other, b"edge-1", &a).unwrap(),
        None,
        "wrong key"
    );
    assert_eq!(
        store.aes_gcm_open(&key, b"edge-1", &a[..20]).unwrap(),
        None,
        "truncated"
    );
    store.destroy_secret(key).unwrap();
    store.destroy_secret(other).unwrap();
}

#[test]
fn a_secret_key_does_only_its_own_job() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let hmac = store
        .generate_secret_key(&unique("n4-kind-h"), SecretKind::Hmac)
        .unwrap();
    let aes = store
        .generate_secret_key(&unique("n4-kind-a"), SecretKind::Aes)
        .unwrap();
    assert!(store.hmac_sha384(&aes, b"x").is_err());
    assert!(store.aes_gcm_seal(&hmac, b"", b"x").is_err());
    // Below the crate's own check, the store itself refuses the wrong use.
    let session = store.session_for_tests();
    let h = KeyStore::secret_handle_for_tests(&hmac);
    let a = KeyStore::secret_handle_for_tests(&aes);
    let mut iv = [0u8; 12];
    let gcm = GcmParams::new(&mut iv, &[], 128.into()).unwrap();
    assert!(session.encrypt(&Mechanism::AesGcm(gcm), h, b"x").is_err());
    assert!(session.sign(&Mechanism::Sha384Hmac, a, b"x").is_err());
    store.destroy_secret(hmac).unwrap();
    store.destroy_secret(aes).unwrap();
}

#[test]
fn secret_keys_cannot_be_exported() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    for kind in [SecretKind::Hmac, SecretKind::Aes] {
        let key = store
            .generate_secret_key(&unique("n4-export"), kind)
            .unwrap();
        let session = store.session_for_tests();
        let handle = KeyStore::secret_handle_for_tests(&key);
        let flags = session
            .get_attributes(
                handle,
                &[AttributeType::Sensitive, AttributeType::Extractable],
            )
            .unwrap();
        assert!(
            flags.contains(&Attribute::Sensitive(true)),
            "{kind:?} {flags:?}"
        );
        assert!(
            flags.contains(&Attribute::Extractable(false)),
            "{kind:?} {flags:?}"
        );
        match session.get_attributes(handle, &[AttributeType::Value]) {
            Err(_) => {}
            Ok(attrs) => assert!(
                !attrs.iter().any(|a| matches!(a, Attribute::Value(_))),
                "{kind:?} key value was returned"
            ),
        }
        let wrapping_key = session
            .generate_key(
                &Mechanism::AesKeyGen,
                &[
                    Attribute::Class(ObjectClass::SECRET_KEY),
                    Attribute::KeyType(KeyType::AES),
                    Attribute::ValueLen(32.into()),
                    Attribute::Token(false),
                    Attribute::Wrap(true),
                ],
            )
            .unwrap();
        assert!(
            session
                .wrap_key(&Mechanism::AesKeyWrapPad, wrapping_key, handle)
                .is_err(),
            "{kind:?} key was wrapped out of the store"
        );
        assert!(session
            .update_attributes(handle, &[Attribute::Extractable(true)])
            .is_err());
        session.destroy_object(wrapping_key).unwrap();
        store.destroy_secret(key).unwrap();
    }
}

// ---- N-5 (#207): a label that names two keys names none ----

#[test]
fn two_secret_keys_with_one_label_are_refused_not_guessed() {
    let Some((_lock, cfg, pin)) = token() else {
        return;
    };
    let store = open(&cfg, &pin);
    let label = unique("n5-twice");
    let a = store.generate_secret_key(&label, SecretKind::Aes).unwrap();
    assert_eq!(
        store.secret_key(&label, SecretKind::Aes).unwrap().label,
        label
    );
    let b = store.generate_secret_key(&label, SecretKind::Aes).unwrap();
    assert!(
        matches!(
            store.secret_key(&label, SecretKind::Aes),
            Err(KeyStoreError::AmbiguousKey(l)) if l == label
        ),
        "a second key with the same label makes the label unusable"
    );
    store.destroy_secret(a).unwrap();
    store.destroy_secret(b).unwrap();
}
