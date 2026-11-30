# Core state store: three sites (CORE-7)

The core's state store (ADR-016) is one NATS JetStream cluster spread over three sites:
two operating regions and a small third site that holds only a vote and a copy. JetStream's
`unique_tag: "site:"` puts a stream's three replicas on three different sites, so losing
any one site loses nothing and writes continue.

1. Copy `plan.example.json` and fill in the real servers, certificate paths and the
   measured round trips between sites.
2. Generate the configs (the plan is checked first; nothing is written if it fails):

   ```
   cargo run -p nexus-core-state --example site_config -- plan.json out/
   ```

   The siting rules: exactly three sites, two `operating` and one `witness`; the witness
   has one server; every site's nearest other site is within 30 ms round trip (SP-4
   decision 3), so a majority confirms a write well inside the 50 ms degraded rule.
3. Each generated config has: the site tag, client and route connections that require
   mutual TLS (`verify: true`), and monitoring (`/healthz`, `/jsz`) on 127.0.0.1 only, for
   the site's own monitoring agent.

The third site has no operators. Its loss shows up like any node's: the core's degraded
rule (CORE-2) raises a Caution after 5 s.
