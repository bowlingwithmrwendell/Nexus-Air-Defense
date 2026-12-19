//! `nad-release` — the release build checks and offline signing steps (RL-1, #475).
//!
//! ```text
//! nad-release compare  <build-a-dir> <build-b-dir>                 exit 0 same; 1 NO RELEASE (names the file)
//! nad-release manifest <inputs.json> <dir> <version> <commit> <expires> [--floor X] [--rollback-to Y]
//!                                                                   unsigned manifest JSON on stdout
//! nad-release sign     <manifest.json> <key-id> <key-label>         one officer, key store (E-2): prints <key-id>:<sig>
//! nad-release seal     <manifest.json> <sig-file>...                nadrel1 wire on stdout
//! nad-release verify   <release.wire> <keys.wire> <root.pub-hex> [<dir>]
//!                                                                   exit 0 accepted; 1 refused (indicator printed)
//! ```
//!
//! `sign` reads the key store from `NAD_PKCS11_MODULE` / `NAD_TOKEN_LABEL` and the officer's PIN
//! from `SOFTHSM_USER_PIN`, never from the command line. Exit 2 means a usage or I/O error.

use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_release::*;
use serde_json::Value;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("compare") if args.len() == 3 => compare(&args[1], &args[2]),
        Some("manifest") if args.len() >= 6 => manifest(&args[1..]),
        Some("sign") if args.len() == 4 => sign_cmd(&args[1], &args[2], &args[3]),
        Some("seal") if args.len() >= 3 => seal_cmd(&args[1], &args[2..]),
        Some("verify") if args.len() == 4 || args.len() == 5 => {
            verify_cmd(&args[1], &args[2], &args[3], args.get(4))
        }
        _ => Err((2, usage())),
    };
    match result {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

type Out = Result<String, (u8, String)>;

fn usage() -> String {
    "usage: nad-release compare|manifest|sign|seal|verify … (see the crate's bin documentation)"
        .into()
}

fn read(path: &str) -> Result<Vec<u8>, (u8, String)> {
    std::fs::read(path).map_err(|e| (2, format!("cannot read {path}: {e}")))
}

fn compare(a: &str, b: &str) -> Out {
    let artefacts = compare_builds(Path::new(a), Path::new(b)).map_err(|m| (1, m.to_string()))?;
    let lines: Vec<String> = artefacts
        .iter()
        .map(|x| format!("  {}  {:>12}  {}", x.sha256, x.size, x.name))
        .collect();
    Ok(format!(
        "SAME: {} artefacts identical bit for bit\n{}",
        artefacts.len(),
        lines.join("\n")
    ))
}

/// `inputs.json`: `{"binaries": [...], "pcr_baseline": {...}, "replication_frame_version": 1,
/// "schemas": [...]}` (kept in the repo, `infra/release/release-inputs.json`).
fn manifest(args: &[String]) -> Out {
    let inputs: Value =
        serde_json::from_slice(&read(&args[0])?).map_err(|e| (2, format!("inputs: {e}")))?;
    let (dir, version, commit, expires) = (&args[1], &args[2], &args[3], &args[4]);
    let mut floor: Option<String> = None;
    let mut rollback_to: Option<String> = None;
    let mut rest = args[5..].iter();
    while let Some(flag) = rest.next() {
        let val = rest
            .next()
            .cloned()
            .ok_or((2, format!("{flag} needs a value")))?;
        match flag.as_str() {
            "--floor" => floor = Some(val),
            "--rollback-to" => rollback_to = Some(val),
            _ => return Err((2, format!("unknown option {flag}"))),
        }
    }
    let binaries: Vec<&str> = inputs["binaries"]
        .as_array()
        .and_then(|a| a.iter().map(Value::as_str).collect())
        .ok_or((2, "inputs: binaries must be a list of names".to_string()))?;
    let schemas: Vec<String> = inputs["schemas"]
        .as_array()
        .and_then(|a| a.iter().map(|s| s.as_str().map(str::to_string)).collect())
        .ok_or((2, "inputs: schemas must be a list".to_string()))?;
    let frame = inputs["replication_frame_version"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or((2, "inputs: replication_frame_version".to_string()))?;
    let artefacts = artefacts_in(Path::new(dir)).map_err(|m| (2, m.to_string()))?;
    let m = build_manifest(
        &ManifestInputs {
            version,
            // With no floor given, the floor stays where rollback is still allowed.
            floor: floor
                .as_deref()
                .or(rollback_to.as_deref())
                .unwrap_or(version),
            rollback_to: rollback_to.as_deref(),
            commit,
            expires,
            binaries: &binaries,
            pcr_baseline: inputs["pcr_baseline"].clone(),
            replication_frame_version: frame,
            schemas,
        },
        &artefacts,
    )
    .map_err(|e| (1, format!("manifest refused: {e}")))?;
    Ok(String::from_utf8(m.to_bytes()).expect("JSON is UTF-8"))
}

fn sign_cmd(manifest_path: &str, key_id: &str, key_label: &str) -> Out {
    let bytes = read(manifest_path)?;
    // An officer signs only a manifest that a verifier would accept.
    Manifest::parse(&bytes).map_err(|e| (1, format!("manifest refused, not signed: {e}")))?;
    let fail = |e: nexus_keystore::KeyStoreError| (2, format!("key store: {e} ({})", e.code()));
    let cfg = KeyStoreConfig::from_env().map_err(fail)?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(fail)?;
    let store =
        KeyStore::open(&cfg, &pin, key_id, &mut |event| eprintln!("{event}")).map_err(fail)?;
    let key = store.signing_key(key_label).map_err(fail)?;
    let sig = sign(
        &KeyStoreSigner {
            store: &store,
            key: &key,
        },
        key_id,
        &bytes,
    )
    .map_err(|e| (2, e))?;
    Ok(sig.to_text())
}

fn seal_cmd(manifest_path: &str, sig_files: &[String]) -> Out {
    let bytes = read(manifest_path)?;
    let mut sigs = Vec::new();
    for f in sig_files {
        let text = String::from_utf8(read(f)?).map_err(|_| (2, format!("{f}: not text")))?;
        sigs.push(
            OfficerSignature::from_text(&text)
                .ok_or((2, format!("{f}: not <key-id>:<hex signature>")))?,
        );
    }
    Ok(String::from_utf8(seal(&bytes, &sigs)).expect("ASCII"))
}

fn verify_cmd(wire: &str, keys: &str, root_hex: &str, dir: Option<&String>) -> Out {
    let now = SystemTime::now();
    let root = unhex(root_hex.trim())
        .and_then(|b| public_key(&b))
        .ok_or((2, "root public key is not P-256 hex".to_string()))?;
    let list = KeyList::open(read(keys)?.trim_ascii(), &root, now)
        .map_err(|r| (1, format!("REFUSED {r}")))?;
    let m =
        verify(read(wire)?.trim_ascii(), &list, now).map_err(|r| (1, format!("REFUSED {r}")))?;
    if let Some(d) = dir {
        m.check_files(Path::new(d))
            .map_err(|r| (1, format!("REFUSED {r}")))?;
    }
    Ok(format!(
        "ACCEPTED release {} (floor {}, rollback to {}), commit {}, {} artefacts{}",
        m.version,
        m.floor,
        m.rollback_to.map_or("none".to_string(), |r| r.to_string()),
        m.commit,
        m.artefacts.len(),
        if dir.is_some() {
            ", every file matches"
        } else {
            ""
        }
    ))
}
