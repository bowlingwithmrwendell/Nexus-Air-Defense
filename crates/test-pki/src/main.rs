//! `nexus-test-pki --out <dir>` — writes a fresh test PKI for the Python harness (E-1, #58).
//!
//! ```text
//! $ nexus-test-pki --out /tmp/pytest-7/pki
//! /tmp/pytest-7/pki/manifest.json
//! ```
//!
//! TEST USE ONLY. Refuses to write inside a git working tree.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = match args.as_slice() {
        [flag, dir] if flag == "--out" => PathBuf::from(dir),
        _ => {
            eprintln!("usage: nexus-test-pki --out <directory outside the repo>");
            return ExitCode::from(2);
        }
    };
    let pki = match nexus_test_pki::TestPki::generate() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nexus-test-pki: could not generate: {e}");
            return ExitCode::FAILURE;
        }
    };
    // C-2: also a server certificate for the node that serves the console (localhost).
    match pki.write_to(&out).and_then(|m| {
        pki.write_service_cert(&out, "node", "edge-node")
            .map(|()| m)
    }) {
        Ok(manifest) => {
            println!("{}", manifest.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nexus-test-pki: {e}");
            ExitCode::FAILURE
        }
    }
}
