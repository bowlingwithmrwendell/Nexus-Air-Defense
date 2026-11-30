//! CORE-7: writes one nats-server config per core server from a site plan.
//!
//! `cargo run -p nexus-core-state --example site_config -- <plan.json> <out dir>`
//!
//! Refuses a plan that breaks the siting rules (three sites, one third site with one
//! server, nearest other site within 30 ms) and writes nothing.

use nexus_core_state::sites::Plan;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, plan, out] = args.as_slice() else {
        eprintln!("usage: site_config <plan.json> <out dir>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(plan).unwrap_or_else(|e| fail(&[format!("{plan}: {e}")]));
    let p = Plan::from_json(&text).unwrap_or_else(|e| fail(&[e]));
    if let Err(problems) = p.check() {
        fail(&problems);
    }
    std::fs::create_dir_all(out).unwrap_or_else(|e| fail(&[format!("{out}: {e}")]));
    for site in &p.sites {
        for s in &site.servers {
            let conf = p.server_conf(&s.name).unwrap_or_else(|e| fail(&e));
            let path = std::path::Path::new(out).join(format!("{}.conf", s.name));
            std::fs::write(&path, conf)
                .unwrap_or_else(|e| fail(&[format!("{}: {e}", path.display())]));
            println!("{} ({})", path.display(), site.id);
        }
    }
}

fn fail(problems: &[String]) -> ! {
    for p in problems {
        eprintln!("{p}");
    }
    std::process::exit(1);
}
