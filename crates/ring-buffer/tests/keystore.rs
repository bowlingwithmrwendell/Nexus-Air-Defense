//! N-5 (#207): the buffer encrypted with a key that never leaves the key store (real SoftHSM).
//!
//! Needs `NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL` and `SOFTHSM_USER_PIN` (CI sets all three).
//! Locally without them the tests print a skip line; **in CI (`CI=true`) anything missing is a
//! failure, never a silent skip.**

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig, SecretKind};
use nexus_ring_buffer::{key_label, KeyStoreSealer, Ring};

fn store() -> Option<KeyStore> {
    match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(cfg), Ok(pin)) => {
            Some(KeyStore::open(&cfg, &pin, "n5-test", &mut |e| panic!("audit: {e}")).unwrap())
        }
        _ if std::env::var_os("CI").is_some() => {
            panic!("CI must run the N-5 key store test: key store settings missing")
        }
        _ => {
            eprintln!("skipping N-5 key store test locally: key store not configured");
            None
        }
    }
}

#[test]
fn records_sealed_in_the_key_store_read_back_only_with_that_key() {
    let Some(ks) = store() else { return };
    let edge = format!("N5T-{}", std::process::id());
    let key = ks
        .generate_secret_key(&key_label(&edge), SecretKind::Aes)
        .unwrap();
    let other = ks
        .generate_secret_key(&key_label(&format!("{edge}-other")), SecretKind::Aes)
        .unwrap();
    let d = std::env::temp_dir().join(format!("nad-n5-ks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);

    let msg = |k: u64| {
        format!(
            r#"{{"track_id":"EDGE-US-SW-04-T{k:05}","pad":"{}"}}"#,
            "y".repeat(900)
        )
    };
    {
        let (mut r, _) = Ring::open(
            &d,
            10_000_000,
            KeyStoreSealer {
                store: &ks,
                key: &key,
            },
        )
        .unwrap();
        for k in 0..50u64 {
            r.append(k * 5_000, msg(k).as_bytes()).unwrap();
        }
    }
    let bytes: Vec<u8> = std::fs::read_dir(&d)
        .unwrap()
        .flat_map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        !bytes.windows(13).any(|w| w == b"EDGE-US-SW-04"),
        "nothing readable on disk"
    );

    let (r, rep) = Ring::open(
        &d,
        10_000_000,
        KeyStoreSealer {
            store: &ks,
            key: &key,
        },
    )
    .unwrap();
    assert_eq!((rep.records, rep.bad_records), (50, 0));
    let (recs, _) = r.records().unwrap();
    assert_eq!(recs[7].payload, msg(7).into_bytes());
    drop(r);

    let (_, rep) = Ring::open(
        &d,
        10_000_000,
        KeyStoreSealer {
            store: &ks,
            key: &other,
        },
    )
    .unwrap();
    assert_eq!(
        rep.records, 0,
        "another key in the same store reads nothing"
    );

    ks.destroy_secret(key).unwrap();
    ks.destroy_secret(other).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}
