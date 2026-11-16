//! Command core service (scaffold). Correlation, health prediction and failover
//! are built in Feature 3 (Command Core & Failover).

use std::process::ExitCode;

fn main() -> ExitCode {
    let harness = std::env::args().skip(1).any(|a| a == "--harness");
    if harness {
        return run_harness();
    }
    println!("nexus-core scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    ExitCode::SUCCESS
}

/// Test-only control channel (F-5). Present only in builds with `--features harness`.
#[cfg(feature = "harness")]
fn run_harness() -> ExitCode {
    struct Svc;
    impl nexus_harness_control::Service for Svc {
        fn name(&self) -> &'static str {
            "nexus-core"
        }
        fn schema_ids(&self) -> Vec<&'static str> {
            nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
        }
    }
    let stdin = std::io::stdin();
    match nexus_harness_control::serve(&mut Svc, stdin.lock(), std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-core: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-core: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
