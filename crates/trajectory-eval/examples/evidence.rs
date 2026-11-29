//! PM-3: the trajectory evidence for the model card, on held-out seeds 801–1000.
//!
//!     cargo run --release -p nexus-trajectory-eval --example evidence -- [dev|held_out] [out.json]

use nexus_trajectory_eval::{report, DEVELOPMENT, HELD_OUT};

fn main() {
    let which = std::env::args().nth(1).unwrap_or_else(|| "held_out".into());
    let seeds = if which == "dev" {
        DEVELOPMENT
    } else {
        HELD_OUT
    };
    let mut r = report(seeds.clone());
    r["seeds"] = format!("{}-{}", seeds.start(), seeds.end()).into();
    let text = serde_json::to_string_pretty(&r).expect("json") + "\n";
    match std::env::args().nth(2) {
        Some(path) => std::fs::write(path, &text).expect("write"),
        None => print!("{text}"),
    }
}
