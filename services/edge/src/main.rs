//! Edge node service (scaffold). Sensor ingestion, Kalman tracking and islanding
//! are built in Feature 2 (Edge Sensing & Islanding).

use std::process::ExitCode;

fn main() -> ExitCode {
    let harness = std::env::args().skip(1).any(|a| a == "--harness");
    if harness {
        return run_harness();
    }
    println!("nexus-edge scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    println!("max grant: {} s", nexus_security::MAX_GRANT_SECONDS);
    ExitCode::SUCCESS
}

/// Test-only control channel (F-5). Present only in builds with `--features harness`.
#[cfg(feature = "harness")]
fn run_harness() -> ExitCode {
    struct Svc;
    impl nexus_harness_control::Service for Svc {
        fn name(&self) -> &'static str {
            "nexus-edge"
        }
        fn schema_ids(&self) -> Vec<&'static str> {
            nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
        }
    }
    let stdin = std::io::stdin();
    match nexus_harness_control::serve(&mut Svc, stdin.lock(), std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-edge: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-edge: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
