//! CORE-7: the core's three sites (SP-4 decisions 2–4, ADR-016).
//!
//! ```text
//!   site A (operating region)      site B (operating region)      site W (third site)
//!   core servers, operators        core servers, operators        one server, no operators
//!          │ replica 1                     │ replica 2                    │ replica 3 (vote + copy)
//!          └──────────── one JetStream cluster, routes over mutual TLS ────┘
//! ```
//!
//! - Every server carries the tag `site:<id>` and JetStream's `unique_tag: "site:"`, so a
//!   stream's three replicas are always on three different sites, whatever servers each
//!   site has. Losing any one site loses one replica: writes continue, nothing is lost.
//! - Client, route and monitoring settings: clients and routes are mutual TLS with
//!   `verify: true`; monitoring (`/healthz`, `/jsz`) listens on loopback only, for the
//!   site's own monitoring agent.
//! - [`Plan::check`] enforces the siting rules before any config is written.

use std::fmt::Write as _;

use serde::Deserialize;

/// The tag prefix that keeps replicas on different sites.
pub const SITE_TAG: &str = "site:";
/// SP-4 decision 3: the nearest other site within about 30 ms round trip.
pub const NEAREST_SITE_MAX_RTT_MS: f64 = 30.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// An operating region: operators and edges connect here.
    Operating,
    /// The third site: holds a vote and a copy; no operators, no edges.
    Witness,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Short id used in the tag, e.g. "east".
    pub id: String,
    pub role: Role,
    pub servers: Vec<Server>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub name: String,
    /// Client listen address, host:port.
    pub listen: String,
    /// Route listen address, host:port.
    pub route_listen: String,
    /// Monitoring port on 127.0.0.1.
    pub monitor_port: u16,
    pub store_dir: String,
    pub tls: Tls,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert_file: String,
    pub key_file: String,
    pub ca_file: String,
}

/// The whole layout plus measured round trips between sites.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub cluster: String,
    pub sites: Vec<Site>,
    /// Round trips in ms between site ids, either order.
    pub rtt_ms: Vec<(String, String, f64)>,
}

impl Plan {
    /// Reads a plan from JSON (see `infra/core-state/plan.example.json`).
    pub fn from_json(text: &str) -> Result<Plan, String> {
        serde_json::from_str(text).map_err(|e| format!("PLAN_JSON: {e}"))
    }

    fn rtt(&self, a: &str, b: &str) -> Option<f64> {
        self.rtt_ms
            .iter()
            .find(|(x, y, _)| (x == a && y == b) || (x == b && y == a))
            .map(|(_, _, r)| *r)
    }

    /// The siting rules. Every problem is listed, not just the first.
    pub fn check(&self) -> Result<(), Vec<String>> {
        let mut e = Vec::new();
        if self.sites.len() != 3 {
            e.push(format!(
                "SITES_COUNT: {} sites; zero loss across regions needs exactly 3",
                self.sites.len()
            ));
        }
        let operating = self
            .sites
            .iter()
            .filter(|s| s.role == Role::Operating)
            .count();
        if operating != 2 {
            e.push(format!(
                "SITES_ROLES: {operating} operating sites; need 2 plus 1 third site"
            ));
        }
        let mut ids: Vec<&str> = self.sites.iter().map(|s| s.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        if ids.len() != self.sites.len() {
            e.push("SITES_DUPLICATE_ID: site ids must differ".into());
        }
        let mut names: Vec<&str> = self
            .sites
            .iter()
            .flat_map(|s| s.servers.iter().map(|v| v.name.as_str()))
            .collect();
        let n = names.len();
        names.sort();
        names.dedup();
        if names.len() != n {
            e.push("SERVERS_DUPLICATE_NAME: server names must differ".into());
        }
        for s in &self.sites {
            if s.id.is_empty() || !s.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                e.push(format!("SITE_ID: {:?} is not a plain name", s.id));
            }
            if s.servers.is_empty() {
                e.push(format!("SITE_EMPTY: site {} has no server", s.id));
            }
            if s.role == Role::Witness && s.servers.len() > 1 {
                e.push(format!(
                    "WITNESS_SIZE: third site {} has {} servers; it needs one",
                    s.id,
                    s.servers.len()
                ));
            }
            // Siting rule: the nearest other site within ~30 ms, so a majority confirms a
            // write well inside the 50 ms degraded rule.
            let nearest = self
                .sites
                .iter()
                .filter(|o| o.id != s.id)
                .filter_map(|o| self.rtt(&s.id, &o.id))
                .fold(None, |m: Option<f64>, r| Some(m.map_or(r, |m| m.min(r))));
            match nearest {
                None if self.sites.len() > 1 => {
                    e.push(format!("RTT_UNKNOWN: no round trip measured from site {}", s.id))
                }
                Some(r) if r > NEAREST_SITE_MAX_RTT_MS => e.push(format!(
                    "RTT_TOO_FAR: nearest other site to {} is {r} ms away (limit {NEAREST_SITE_MAX_RTT_MS} ms)",
                    s.id
                )),
                _ => {}
            }
        }
        if e.is_empty() {
            Ok(())
        } else {
            Err(e)
        }
    }

    /// nats-server configuration for one server, or the plan's problems.
    pub fn server_conf(&self, server_name: &str) -> Result<String, Vec<String>> {
        self.check()?;
        let (site, me) = self
            .sites
            .iter()
            .find_map(|s| {
                s.servers
                    .iter()
                    .find(|v| v.name == server_name)
                    .map(|v| (s, v))
            })
            .ok_or_else(|| vec![format!("SERVER_UNKNOWN: {server_name}")])?;
        let routes: Vec<String> = self
            .sites
            .iter()
            .flat_map(|s| s.servers.iter())
            .filter(|v| v.name != me.name)
            .map(|v| format!("\"nats-route://{}\"", v.route_listen))
            .collect();
        let tls = |t: &Tls| {
            format!(
                "tls {{ cert_file: \"{}\", key_file: \"{}\", ca_file: \"{}\", verify: true, timeout: 2 }}",
                t.cert_file, t.key_file, t.ca_file
            )
        };
        let mut c = String::new();
        let _ = writeln!(
            c,
            "# Generated by nexus-core-state sites (CORE-7). Site {} ({:?}).",
            site.id, site.role
        );
        let _ = writeln!(c, "server_name: {}", me.name);
        let _ = writeln!(c, "server_tags: [\"{SITE_TAG}{}\"]", site.id);
        let _ = writeln!(c, "listen: {}", me.listen);
        let _ = writeln!(c, "{}", tls(&me.tls));
        let _ = writeln!(c, "http: 127.0.0.1:{}", me.monitor_port);
        let _ = writeln!(
            c,
            "jetstream {{ store_dir: \"{}\", unique_tag: \"{SITE_TAG}\" }}",
            me.store_dir
        );
        let _ = writeln!(
            c,
            "cluster {{ name: {}, listen: {}, routes: [{}]\n  {} }}",
            self.cluster,
            me.route_listen,
            routes.join(", "),
            tls(&me.tls)
        );
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(name: &str, n: u16) -> Server {
        Server {
            name: name.into(),
            listen: format!("10.0.0.{n}:4222"),
            route_listen: format!("10.0.0.{n}:6222"),
            monitor_port: 8222,
            store_dir: format!("/var/lib/nad/js-{name}"),
            tls: Tls {
                cert_file: format!("/etc/nad/{name}.cert.pem"),
                key_file: format!("/etc/nad/{name}.key.pem"),
                ca_file: "/etc/nad/ca.cert.pem".into(),
            },
        }
    }

    fn plan() -> Plan {
        Plan {
            cluster: "nad-core".into(),
            sites: vec![
                Site {
                    id: "east".into(),
                    role: Role::Operating,
                    servers: vec![server("e1", 1), server("e2", 2)],
                },
                Site {
                    id: "west".into(),
                    role: Role::Operating,
                    servers: vec![server("w1", 3), server("w2", 4)],
                },
                Site {
                    id: "third".into(),
                    role: Role::Witness,
                    servers: vec![server("t1", 5)],
                },
            ],
            rtt_ms: vec![
                ("east".into(), "west".into(), 35.0),
                ("east".into(), "third".into(), 12.0),
                ("west".into(), "third".into(), 24.0),
            ],
        }
    }

    #[test]
    fn a_good_plan_passes() {
        assert_eq!(plan().check(), Ok(()));
    }

    #[test]
    fn the_config_tags_the_site_and_spreads_replicas_by_site() {
        let c = plan().server_conf("w2").unwrap();
        assert!(c.contains("server_name: w2\n"));
        assert!(c.contains("server_tags: [\"site:west\"]"));
        assert!(c.contains("unique_tag: \"site:\""));
        assert!(c.contains("cluster { name: nad-core, listen: 10.0.0.4:6222"));
        for other in [
            "10.0.0.1:6222",
            "10.0.0.2:6222",
            "10.0.0.3:6222",
            "10.0.0.5:6222",
        ] {
            assert!(c.contains(&format!("nats-route://{other}")), "{other}");
        }
        assert!(
            !c.contains("nats-route://10.0.0.4:6222"),
            "no route to itself"
        );
    }

    #[test]
    fn clients_and_routes_are_mutual_tls_and_monitoring_is_loopback() {
        let c = plan().server_conf("t1").unwrap();
        assert_eq!(
            c.matches("verify: true").count(),
            2,
            "client and route TLS:\n{c}"
        );
        assert!(c.contains("http: 127.0.0.1:8222"));
        assert!(!c.contains("no_auth_user") && !c.contains("authorization"));
    }

    #[test]
    fn two_sites_are_refused() {
        let mut p = plan();
        p.sites.remove(1);
        let e = p.check().unwrap_err();
        assert!(e.iter().any(|m| m.starts_with("SITES_COUNT")), "{e:?}");
        assert!(e.iter().any(|m| m.starts_with("SITES_ROLES")), "{e:?}");
        assert!(p.server_conf("e1").is_err(), "no config from a bad plan");
    }

    #[test]
    fn a_third_site_with_two_servers_is_refused() {
        let mut p = plan();
        p.sites[2].servers.push(server("t2", 6));
        assert!(p
            .check()
            .unwrap_err()
            .iter()
            .any(|m| m.starts_with("WITNESS_SIZE")));
    }

    #[test]
    fn nearest_site_at_30_ms_is_allowed_and_30_1_ms_is_not() {
        let mut p = plan();
        p.rtt_ms = vec![
            ("east".into(), "west".into(), 80.0),
            ("east".into(), "third".into(), 30.0),
            ("west".into(), "third".into(), 30.0),
        ];
        assert_eq!(p.check(), Ok(()));
        p.rtt_ms[2].2 = 30.1;
        let e = p.check().unwrap_err();
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].starts_with("RTT_TOO_FAR: nearest other site to west is 30.1 ms"));
    }

    #[test]
    fn a_site_with_no_measured_round_trip_is_refused() {
        let mut p = plan();
        p.rtt_ms.retain(|(a, b, _)| a != "west" && b != "west");
        assert!(p
            .check()
            .unwrap_err()
            .iter()
            .any(|m| m.starts_with("RTT_UNKNOWN: no round trip measured from site west")));
    }

    #[test]
    fn duplicate_names_and_ids_are_refused() {
        let mut p = plan();
        p.sites[1].servers[0].name = "e1".into();
        p.sites[2].id = "east".into();
        let e = p.check().unwrap_err();
        assert!(e.iter().any(|m| m.starts_with("SERVERS_DUPLICATE_NAME")));
        assert!(e.iter().any(|m| m.starts_with("SITES_DUPLICATE_ID")));
    }

    #[test]
    fn the_example_plan_in_infra_is_valid() {
        let text = include_str!("../../../infra/core-state/plan.example.json");
        let p = Plan::from_json(text).unwrap();
        assert_eq!(p.check(), Ok(()));
        assert_eq!(
            p.sites.iter().filter(|s| s.role == Role::Witness).count(),
            1
        );
    }

    #[test]
    fn an_unknown_field_in_a_plan_is_refused() {
        let e = Plan::from_json(r#"{"cluster":"c","sites":[],"rtt_ms":[],"tls_verify":false}"#)
            .unwrap_err();
        assert!(e.contains("unknown field"), "{e}");
    }

    #[test]
    fn an_unknown_server_gets_no_config() {
        assert_eq!(
            plan().server_conf("nope").unwrap_err(),
            vec!["SERVER_UNKNOWN: nope".to_string()]
        );
    }
}
