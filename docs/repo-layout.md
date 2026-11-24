# Repository layout (F-4)

```
Nexus-Air-Defense/
├── Cargo.toml            Rust workspace (ADR-001)
├── Cargo.lock            Pinned dependency versions (committed for reproducible, air-gapped builds)
├── schemas/              ★ The three blueprint schemas — the ONLY copy in the repo
├── crates/
│   ├── schemas/          Embeds schemas/ into every Rust service
│   ├── security/         mTLS, PKCS#11 card checks, audit events (Feature 1)
│   ├── bus/              Message bus client: NATS + JetStream over mutual TLS, edge leaf to core hub (E-3, ADR-002)
│   ├── edge-access/      Edge sessions: open only from a core-signed token; read-only on islanding, remote and API sessions end (A-3)
│   ├── keystore/         Signing keys in a PKCS#11 key store, never in a file (E-2; SoftHSM2 now, YubiHSM later)
│   ├── link-monitor/     When an edge islands, degrades or rejoins: loss, latency, cut and silent-probe rules (E-4)
│   ├── posture/          Device posture: TPM quotes, fresh nonces, PCR baseline (E-6; swtpm now, TPM 2.0 later)
│   ├── revocation/       Revocation push: lists signed in the key store, applied at the edge ≤ 1 s, acknowledged (A-6)
│   ├── signin/           Core card sign-in: card vs CA root, 15-min tokens from the key store, posture on every use (A-1a)
│   ├── test-pki/         TEST ONLY: throwaway CA, virtual cards, revocation list, made at test time (E-1)
│   └── worm-log/         WORM security log: hash-chained audit records, key-store-signed checkpoints, append-only JetStream stream, core mirror kept 3 years (A-9, ADR-004)
├── services/
│   ├── edge/             Edge node service (Feature 2)
│   ├── signin-gateway/   Card sign-in gateway in front of Keycloak: checks the card, audits every attempt (A-1b, ADR-003)
│   └── core/             Command core service (Feature 3)
├── console/              Operator console, TypeScript (Feature 4)
├── infra/                Infrastructure as code, air-gapped
├── test-harness/         Python harness: 59 test cases, simulator, target.py interface
├── docs/decisions/       Architecture decision records (ADR-001 …)
└── Architecture.MD, Design-Decisions.MD, Phase-3-Backlog.MD, Repo-Safeguards.MD
```

## Rules

- **One copy of each schema.** Services and harness both read `schemas/`; a test fails if a duplicate appears.
- **Rust code** goes in `crates/` (shared libraries) or `services/` (deployable programs).
- **Nothing caches a credential** (strict access by default), in any directory.
- **No key or certificate is committed.** Test ones come from `crates/test-pki` at test time; a production build refuses them.

## Try it

```sh
cargo test                      # Rust: schema crate + security crate tests
cargo run -p nexus-edge         # prints the schemas the edge service embeds
cd test-harness && pytest       # harness, now reading schemas/ at the repo root
```
