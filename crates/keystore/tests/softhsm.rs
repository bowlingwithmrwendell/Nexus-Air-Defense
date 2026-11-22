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
use nexus_keystore::{pin_from_env, AuthPin, KeyStore, KeyStoreConfig, KeyStoreError};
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
    let got = KeyStore::open(&cfg, &pin, "edge-01", &mut |_| {});
    assert_eq!(
        got.err(),
        Some(KeyStoreError::TokenNotFound("no-such-token".into()))
    );
}
