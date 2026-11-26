//! `aero-sign <bundle.json> <signed.out> [key label]`: signs an `aero.reference.v1` bundle with
//! the import key in the key store (R-2, ADR-005 step 3). Runs on the **internet side**, after
//! `nasr-bundle`, before the bundle crosses the air gap on removable media.
//!
//! Key store settings come from the environment only (`NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL`,
//! `SOFTHSM_USER_PIN`); the key never leaves the store. It prints what the two people at the
//! core compare before they sign the import: the FAA download's SHA-256 and the bundle's.

use std::process::ExitCode;

use nexus_aero_import::{bundle_digest, seal, KeyStoreBundleSigner};
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};

/// Default label of the import key in the key store.
const DEFAULT_KEY: &str = "nad-aero-import";

fn run(args: &[String]) -> Result<(), String> {
    let (input, output, label) = match args {
        [i, o] => (i, o, DEFAULT_KEY),
        [i, o, l] => (i, o, l.as_str()),
        _ => return Err("usage: aero-sign <bundle.json> <signed.out> [key label]".into()),
    };
    let body = std::fs::read(input).map_err(|e| format!("{input}: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("{input} is not JSON: {e}"))?;
    let faa = v["source"]["sha256"]
        .as_str()
        .ok_or("bundle has no source.sha256")?;
    let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let store = KeyStore::open(&cfg, &pin, "aero-sign", &mut |e| eprintln!("audit: {e}"))
        .map_err(|e| e.to_string())?;
    let key = store.signing_key(label).map_err(|e| e.to_string())?;
    let wire = seal(
        &KeyStoreBundleSigner {
            store: &store,
            key: &key,
        },
        &body,
    )?;
    std::fs::write(output, &wire).map_err(|e| format!("{output}: {e}"))?;
    println!(
        "cycle         {} to {}",
        v["cycle_effective"], v["cycle_expires"]
    );
    println!("records       {}", v["record_count"]);
    println!("faa_sha256    {faa}");
    println!("bundle_sha256 {}", bundle_digest(&wire));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aero-sign: {e}");
            ExitCode::from(2)
        }
    }
}
