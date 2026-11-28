//! `nasr-bundle <APT_BASE.csv> <out.json> [--iata <airports.csv>]`: build an
//! `aero.reference.v1` bundle from one FAA NASR cycle (R-1, #128). Runs on the internet side;
//! R-2 signs the result before import.
//!
//! R-5 (#132): with `--iata`, IATA codes from OurAirports `airports.csv` are added as display
//! labels. Conflicts and unmatched codes are listed; they leave labels off, never the bundle.
//!
//! Exit codes: 0 bundle written · 1 rows with problems (each listed by line; no bundle written)
//! · 2 usage or file error.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (input, output, iata) = match args.as_slice() {
        [i, o] => (i, o, None),
        [i, o, flag, a] if flag == "--iata" => (i, o, Some(a)),
        _ => {
            eprintln!("usage: nasr-bundle <APT_BASE.csv> <out.json> [--iata <airports.csv>]");
            return ExitCode::from(2);
        }
    };
    // Read the label file first: a bad label file is a usage error, found before any work.
    let labels = match iata {
        None => None,
        Some(path) => match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                nexus_aero_reference::iata::read_ourairports(&b).map_err(|e| e.to_string())
            }) {
            Ok(l) => Some((path, l)),
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::from(2);
            }
        },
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
        Ok(mut bundle) => {
            if let Some((path, (rows, sha))) = &labels {
                let r = bundle.add_iata_labels(rows, sha);
                println!("iata      {path} (sha256 {sha}; display labels only)");
                println!("  labelled                         {}", r.labelled);
                println!("  no label                         {}", r.unlabelled);
                println!("  to look at                       {}", r.issues.len());
                for i in &r.issues {
                    println!("    {i}");
                }
            }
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
