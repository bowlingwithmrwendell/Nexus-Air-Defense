//! `nasr-bundle <APT_BASE.csv> <out.json>`: build an `aero.reference.v1` bundle from one FAA
//! NASR cycle (R-1, #128). Runs on the internet side; R-2 signs the result before import.
//!
//! Exit codes: 0 bundle written · 1 rows with problems (each listed by line; no bundle written)
//! · 2 usage or file error.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        eprintln!("usage: nasr-bundle <APT_BASE.csv> <out.json>");
        return ExitCode::from(2);
    };
    let bytes = match std::fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {input}: {e}");
            return ExitCode::from(2);
        }
    };
    let reading = match nexus_aero_reference::read_apt_base(&bytes) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{input}: {e}");
            return ExitCode::from(2);
        }
    };

    println!("file      {input}");
    println!("sha256    {}", reading.sha256);
    if let Some(d) = reading.cycle_effective {
        println!("cycle     {d}");
    }
    println!("rows      {}", reading.rows_read);
    println!("good      {}", reading.records.len());
    println!("problems  {}", reading.problems.len());
    for (k, v) in reading.counts() {
        println!("  {k:<32} {v}");
    }

    match reading.into_bundle() {
        Ok(bundle) => {
            let tmp = format!("{output}.partial");
            if let Err(e) =
                std::fs::write(&tmp, bundle.to_json()).and_then(|_| std::fs::rename(&tmp, output))
            {
                eprintln!("cannot write {output}: {e}");
                return ExitCode::from(2);
            }
            println!(
                "bundle    {output} ({} records, valid {} to {})",
                bundle.record_count, bundle.cycle_effective, bundle.cycle_expires
            );
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for p in &problems {
                eprintln!("{p}");
            }
            eprintln!(
                "no bundle written: fix the {} problem(s) above, or wait for the next cycle",
                problems.len()
            );
            ExitCode::from(1)
        }
    }
}
