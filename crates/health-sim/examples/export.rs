//! PM-4: writes the runs as JSON lines for offline training (PM-5, Python with scikit-learn).
//!
//!     cargo run -p nexus-health-sim --example export -- <out-dir>
//!
//! Writes `<out-dir>/development.jsonl` (seeds 1–800) and `<out-dir>/held_out.jsonl`
//! (seeds 801–1000). One line per sample:
//! `{"seed", "kind", "t_s", "fails_within_1h", "message"}`. Synthetic only (G-4).

use std::io::Write;

use nexus_health_sim::{run, DEVELOPMENT, HELD_OUT};
use serde_json::json;

fn main() -> std::io::Result<()> {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "health-sim-out".into());
    std::fs::create_dir_all(&out)?;
    for (name, seeds) in [("development", DEVELOPMENT), ("held_out", HELD_OUT)] {
        let path = std::path::Path::new(&out).join(format!("{name}.jsonl"));
        let mut f = std::io::BufWriter::new(std::fs::File::create(&path)?);
        let mut lines = 0u64;
        for seed in seeds {
            let r = run(seed);
            for s in r.samples {
                let row = json!({"seed": seed, "kind": r.kind.as_str(), "t_s": s.t_s,
                                 "fails_within_1h": s.fails_within_1h, "message": s.message});
                writeln!(f, "{row}")?;
                lines += 1;
            }
        }
        f.flush()?;
        eprintln!("{}: {lines} samples", path.display());
    }
    Ok(())
}
