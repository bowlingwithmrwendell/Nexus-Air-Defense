//! `nasr-bundle <APT_BASE.csv> <out.json> [--iata <airports.csv>]
//!             [--airspace <Class_Airspace.shp> <CLS_ARSP.csv>]`: build an
//! `aero.reference.v1` bundle from one FAA NASR cycle (R-1, #128). Runs on the internet side;
//! R-2 signs the result before import.
//!
//! R-5 (#132): with `--iata`, IATA codes from OurAirports `airports.csv` are added as display
//! labels. Conflicts and unmatched codes are listed; they leave labels off, never the bundle.
//!
//! R-4 (#131): with `--airspace`, the Class B, C and D polygons from the NASR class airspace
//! shapefile (its `.dbf` beside it) are added. `CLS_ARSP.csv` from the same release dates them.
//! Any bad record, or a cycle that differs from the register's, writes no bundle.
//!
//! Exit codes: 0 bundle written · 1 rows with problems (each listed by line; no bundle written)
//! · 2 usage or file error.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || {
        eprintln!(
            "usage: nasr-bundle <APT_BASE.csv> <out.json> [--iata <airports.csv>] \
             [--airspace <Class_Airspace.shp> <CLS_ARSP.csv>]"
        );
        ExitCode::from(2)
    };
    let (input, output) = match args.as_slice() {
        [i, o, ..] if !i.starts_with("--") && !o.starts_with("--") => (i, o),
        _ => return usage(),
    };
    let (mut iata, mut airspace_args) = (None, None);
    let mut rest = &args[2..];
    while !rest.is_empty() {
        match rest {
            [flag, a, more @ ..] if flag == "--iata" && iata.is_none() => {
                iata = Some(a);
                rest = more;
            }
            [flag, shp, cls, more @ ..] if flag == "--airspace" && airspace_args.is_none() => {
                airspace_args = Some((shp, cls));
                rest = more;
            }
            _ => return usage(),
        }
    }
    // Read the airspace files first too: an unusable file is found before any work.
    let airspace = match airspace_args {
        None => None,
        Some((shp_path, cls_path)) => {
            let dbf_path = match shp_path.strip_suffix(".shp") {
                Some(stem) => format!("{stem}.dbf"),
                None => {
                    eprintln!("{shp_path}: the shapefile must end in .shp (its .dbf beside it)");
                    return ExitCode::from(2);
                }
            };
            let read = || -> Result<_, String> {
                let shp = std::fs::read(shp_path).map_err(|e| format!("{shp_path}: {e}"))?;
                let dbf = std::fs::read(&dbf_path).map_err(|e| format!("{dbf_path}: {e}"))?;
                let cls = std::fs::read(cls_path).map_err(|e| format!("{cls_path}: {e}"))?;
                let reading = nexus_aero_reference::airspace::read_shapefile(&shp, &dbf)
                    .map_err(|e| format!("{shp_path}: {e}"))?;
                let table = nexus_aero_reference::airspace::read_cls_arsp(&cls)
                    .map_err(|e| format!("{cls_path}: {e}"))?;
                Ok((reading, table))
            };
            match read() {
                Ok(r) => Some((shp_path, r)),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            }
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
            if let Some((path, (reading, table))) = airspace {
                println!("airspace  {path} (sha256 {})", reading.shp_sha256);
                println!("  dbf sha256                       {}", reading.dbf_sha256);
                println!(
                    "  cycle from CLS_ARSP.csv          {} (sha256 {})",
                    table.cycle_effective, table.sha256
                );
                println!(
                    "  records read                     {}",
                    reading.records_read
                );
                for (c, k) in &reading.other_classes {
                    println!("  class {c:<3} (not carried)           {k}");
                }
                println!(
                    "  problems                         {}",
                    reading.problems.len()
                );
                let (read, stored) = (reading.points_read, reading.points_stored);
                match bundle.add_airspace(reading, &table) {
                    Ok(r) => {
                        for (c, k) in &r.by_class {
                            println!("  class {c}                          {k}");
                        }
                        println!(
                            "  points                           {read} read, {stored} stored \
                             (within {} m)",
                            nexus_aero_reference::airspace::SIMPLIFY_TOLERANCE_M
                        );
                        println!("  to look at                       {}", r.issues.len());
                        for i in &r.issues {
                            println!("    {i}");
                        }
                    }
                    Err(problems) => {
                        for p in &problems {
                            eprintln!("{p}");
                        }
                        eprintln!(
                            "no bundle written: fix the {} airspace problem(s) above, or wait \
                             for the next cycle",
                            problems.len()
                        );
                        return ExitCode::from(1);
                    }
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
