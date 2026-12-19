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
//!
//! RL-7 (#481), at the key ceremony and after it:
//! nad-release generate-key <key-label>                              new P-256 key made inside the key store; prints its public key
//! nad-release public-key <key-label>                                SEC1 public key (hex) of a key-store key
//! nad-release key-list <version> <expires> <root-label> <id>=<officer>=<pubhex>... [--po <id>=<person>=<pubhex>]
//!                                                                   root signs the list in its key store: keys wire
//! nad-release rotate   <held-keys.wire> <new-keys.wire> <root.pub-hex>
//!                                                                   exit 0 if the new list is exactly the next version
//! nad-release approve-floor <manifest.json> <po-key-label>          Product Owner approval wire (nadpo1)
//! nad-release check-floor <release.wire> <keys.wire> <root.pub-hex> <held-floor> [<approval.wire>]
//! nad-release warnings <keys.wire> <root.pub-hex> [<release.wire>...]
//!                                                                   ADR-019 ladder: one line per warning due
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
        Some("generate-key") if args.len() == 2 => generate_key_cmd(&args[1]),
        Some("public-key") if args.len() == 2 => public_key_cmd(&args[1]),
        Some("key-list") if args.len() >= 6 => key_list_cmd(&args[1..]),
        Some("rotate") if args.len() == 4 => rotate_cmd(&args[1], &args[2], &args[3]),
        Some("approve-floor") if args.len() == 3 => approve_floor_cmd(&args[1], &args[2]),
        Some("check-floor") if args.len() == 5 || args.len() == 6 => {
            check_floor_cmd(&args[1], &args[2], &args[3], &args[4], args.get(5))
        }
        Some("warnings") if args.len() >= 3 => warnings_cmd(&args[1], &args[2], &args[3..]),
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

fn root_key(root_hex: &str) -> Result<p256::ecdsa::VerifyingKey, (u8, String)> {
    unhex(root_hex.trim())
        .and_then(|b| public_key(&b))
        .ok_or((2, "root public key is not P-256 hex".to_string()))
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

fn key_store(who: &str) -> Result<KeyStore, (u8, String)> {
    let cfg = KeyStoreConfig::from_env().map_err(ks_fail)?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(ks_fail)?;
    KeyStore::open(&cfg, &pin, who, &mut |event| eprintln!("{event}")).map_err(ks_fail)
}

fn ks_fail(e: nexus_keystore::KeyStoreError) -> (u8, String) {
    (2, format!("key store: {e} ({})", e.code()))
}

fn sign_cmd(manifest_path: &str, key_id: &str, key_label: &str) -> Out {
    let bytes = read(manifest_path)?;
    // An officer signs only a manifest that a verifier would accept.
    Manifest::parse(&bytes).map_err(|e| (1, format!("manifest refused, not signed: {e}")))?;
    let store = key_store(key_id)?;
    let key = store.signing_key(key_label).map_err(ks_fail)?;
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
    let root = root_key(root_hex)?;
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

/// At the ceremony: the key is made inside the store, sensitive and non-extractable (E-2).
/// An existing label is never overwritten.
fn generate_key_cmd(label: &str) -> Out {
    let store = key_store(label)?;
    if store.signing_key(label).is_ok() {
        return Err((
            1,
            format!("a key labelled {label:?} already exists; nothing generated"),
        ));
    }
    store.generate_signing_key(label).map_err(ks_fail)?;
    drop(store);
    public_key_cmd(label)
}

fn public_key_cmd(label: &str) -> Out {
    let store = key_store(label)?;
    let key = store.signing_key(label).map_err(ks_fail)?;
    let raw = store.public_key(&key).map_err(ks_fail)?;
    let point = public_key(&raw).ok_or((2, "key store key is not P-256".to_string()))?;
    Ok(nexus_revocation::hex(&point.to_sec1_bytes()))
}

type Entry = (String, String, Vec<u8>);

fn entry(spec: &str) -> Result<Entry, (u8, String)> {
    let mut p = spec.splitn(3, '=');
    match (p.next(), p.next(), p.next().and_then(unhex)) {
        (Some(id), Some(who), Some(pk)) if public_key(&pk).is_some() => {
            Ok((id.into(), who.into(), pk))
        }
        _ => Err((
            2,
            format!("{spec}: expected <id>=<person>=<P-256 public key hex>"),
        )),
    }
}

/// At the key ceremony: the root, in its offline key store, signs the list of release keys.
fn key_list_cmd(args: &[String]) -> Out {
    let version: u64 = args[0]
        .parse()
        .map_err(|_| (2, "version must be a number".to_string()))?;
    let expires =
        parse_utc(&args[1]).ok_or((2, "expires must be YYYY-MM-DDTHH:MM:SSZ".to_string()))?;
    let root_label = &args[2];
    let mut officers = Vec::new();
    let mut owner = None;
    let mut rest = args[3..].iter();
    while let Some(a) = rest.next() {
        if a == "--po" {
            owner = Some(entry(
                rest.next().ok_or((2, "--po needs a value".to_string()))?,
            )?);
        } else {
            officers.push(entry(a)?);
        }
    }
    let refs: Vec<(&str, &str, &[u8])> = officers
        .iter()
        .map(|(i, o, k)| (i.as_str(), o.as_str(), k.as_slice()))
        .collect();
    let po = owner
        .as_ref()
        .map(|(i, o, k)| (i.as_str(), o.as_str(), k.as_slice()));
    let body = key_list_body_with_owner(version, expires, &refs, po);
    let store = key_store(root_label)?;
    let key = store.signing_key(root_label).map_err(ks_fail)?;
    let sig = store.sign(&key, &body).map_err(ks_fail)?;
    let wire = seal_key_list(&body, &sig);
    // Check what was just made exactly as every node will, before anyone carries it out.
    let root_pub = public_key(&store.public_key(&key).map_err(ks_fail)?)
        .ok_or((2, "root key is not P-256".to_string()))?;
    KeyList::open(&wire, &root_pub, SystemTime::now()).map_err(|r| (1, format!("REFUSED {r}")))?;
    Ok(String::from_utf8(wire).expect("ASCII"))
}

fn rotate_cmd(held: &str, new: &str, root_hex: &str) -> Out {
    let now = SystemTime::now();
    let root = root_key(root_hex)?;
    let held = KeyList::open(read(held)?.trim_ascii(), &root, now)
        .map_err(|r| (1, format!("REFUSED held list: {r}")))?;
    let next = held
        .rotate(read(new)?.trim_ascii(), &root, now)
        .map_err(|r| (1, format!("REFUSED {r}")))?;
    Ok(format!(
        "ACCEPTED key list v{} replaces v{} ({} release keys)",
        next.version,
        held.version,
        next.keys.len()
    ))
}

fn approve_floor_cmd(manifest_path: &str, po_label: &str) -> Out {
    let m = Manifest::parse(&read(manifest_path)?)
        .map_err(|e| (1, format!("manifest refused, not approved: {e}")))?;
    let store = key_store(po_label)?;
    let key = store.signing_key(po_label).map_err(ks_fail)?;
    let wire = keys::approve_floor(
        &KeyStoreSigner {
            store: &store,
            key: &key,
        },
        &m,
    )
    .map_err(|e| (2, e))?;
    Ok(String::from_utf8(wire).expect("ASCII"))
}

fn check_floor_cmd(
    wire: &str,
    keys_path: &str,
    root_hex: &str,
    held_floor: &str,
    approval: Option<&String>,
) -> Out {
    let now = SystemTime::now();
    let list = KeyList::open(read(keys_path)?.trim_ascii(), &root_key(root_hex)?, now)
        .map_err(|r| (1, format!("REFUSED {r}")))?;
    let m =
        verify(read(wire)?.trim_ascii(), &list, now).map_err(|r| (1, format!("REFUSED {r}")))?;
    let held = Version::parse(held_floor).ok_or((2, "held floor must be X.Y.Z".to_string()))?;
    let approval = approval.map(|p| read(p)).transpose()?;
    keys::check_floor(&m, held, approval.as_deref().map(<[u8]>::trim_ascii), &list)
        .map_err(|r| (1, format!("REFUSED {r}")))?;
    Ok(if keys::raises_floor(&m, held) {
        format!(
            "ACCEPTED: release {} raises the floor {held} -> {}, approved by the Product Owner",
            m.version, m.floor
        )
    } else {
        format!(
            "ACCEPTED: release {} keeps the floor at or below {held}; no approval needed",
            m.version
        )
    })
}

fn warnings_cmd(keys_path: &str, root_hex: &str, releases: &[String]) -> Out {
    let now = SystemTime::now();
    let list = KeyList::open(read(keys_path)?.trim_ascii(), &root_key(root_hex)?, now)
        .map_err(|r| (1, format!("REFUSED {r}")))?;
    let mut manifests = Vec::new();
    for r in releases {
        manifests.push(
            verify(read(r)?.trim_ascii(), &list, now)
                .map_err(|e| (1, format!("REFUSED {r}: {e}")))?,
        );
    }
    let refs: Vec<&Manifest> = manifests.iter().collect();
    let w = keys::expiry_warnings(&list, &refs, now);
    Ok(if w.is_empty() {
        "No expiry warnings: key list and manifests have more than 21 days left".into()
    } else {
        w.iter()
            .map(keys::ExpiryWarning::message)
            .collect::<Vec<_>>()
            .join("\n")
    })
}
