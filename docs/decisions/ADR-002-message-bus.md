# ADR-002 — Message bus for edge-to-core telemetry

**Story:** F-2 (#20) · **Status:** ACCEPTED — 2026-11-16, Product Owner · **Date:** 2026-11-16
**Depends on:** ADR-001 (Rust services) · **Rules applied:** Strict access by default · free-tier tools only · air-gapped

## What the bus must do (from `Architecture.MD` and `Design-Decisions.MD`)

| Need | Source | Limit |
|---|---|---|
| Deterministic, low-latency transport for radar, ADS-B/IFF, RF and environmental data | FR-1.1 | Must leave room inside the 50 ms edge budget (FR-1.2) |
| Encrypted backhaul with mutual TLS and hardware-backed certificates | FR-1.3 | AES-256-GCM, HSM/TPM keys |
| Keep working when the site is cut off | 4.1 | Local tracking and consoles never stop |
| Buffer everything while cut off, encrypted | 4.1 | 72 hours, then **ordered** replay on reconnect |
| Revocations travel ahead of telemetry | DD-01 §1, §6 (A-6, A-7) | Revocation list applied **before** replay |
| No data loss when a core region fails | 4.3 | RPO 0, RTO ≤ 5 s |
| Builds and runs with no internet | All | Single binaries, vendored dependencies |

## Options

| | **A. NATS + JetStream** | B. Eclipse Zenoh | C. DDS (Eclipse Cyclone DDS) | D. Apache Kafka |
|---|---|---|---|---|
| What it is | Lightweight messaging server with a built-in persistence layer (JetStream) | Rust-native pub/sub designed for edge-to-cloud | OMG standard for real-time data sharing, widely used in naval and defense systems | High-throughput event log |
| Cut-off site keeps working | **Leaf node** at each site with its own JetStream domain; streams can be mirrored/sourced to the core after reconnect | Peer-to-peer and router modes suit edge | Works peer-to-peer on a LAN; WAN needs extra routing | Weak: clusters do not like being partitioned |
| 72 h encrypted buffer + ordered replay | JetStream file streams with age limits; **encryption at rest** (ChaCha20-Poly1305 or AES-GCM); replay in sequence order | Storage plugins exist; replay semantics less clear | Durability QoS exists but not built for 72 h stores | Strong ordered log, but heavy for an edge site |
| Revocations first | Separate `security.revocations` stream; edge consumes it to the end before replaying telemetry | Possible in app code | Possible in app code | Possible in app code |
| mTLS | Yes — client certificates required (`verify`), optionally mapped to identities | To verify in spike | DDS Security spec | Yes |
| Rust support | Official async Rust client | Native (Rust is the reference implementation) | C core with Rust bindings / pure-Rust alternatives | Rust clients wrap a C library |
| Weight at the edge | Single small binary | Small | Library, no broker | Needs a Java runtime and multiple nodes |
| Licence / cost | Apache-2.0 / free | EPL-2.0 or Apache-2.0 / free | EPL-2.0 + EDL-1.0 / free | Apache-2.0 / free |

## Recommendation

**A. NATS + JetStream**, laid out like this:

```
 EDGE SITE (one per radar site)                 COMMAND CORE (per region)
 ┌───────────────────────────────┐   mTLS    ┌──────────────────────────────┐
 │ sensor adapters ─► NATS leaf  │══════════►│ NATS cluster (3 nodes, Raft) │
 │   (Rust)           node       │ backhaul  │   JetStream, RPO 0           │
 │                    + JetStream│           │                              │
 │   72 h encrypted stream ──────┼─ replay ─►│ core services (Rust)         │
 │   security.revocations ◄──────┼── first ──┤ revocation publisher         │
 │ local console keeps updating  │           │ consoles                     │
 └───────────────────────────────┘           └──────────────────────────────┘
```

Why A:

- It is the only option that covers every row above out of the box: local operation at the site, an encrypted 72-hour store, ordered replay and mTLS.
- It is a single small binary per site, free, and runs air-gapped.
- Its 3-node clustering at the core matches the "1 of 3 consensus nodes lost" degraded-core rule in 4.3.

**Fallback:** Zenoh (B) if the Sprint 1 spike shows NATS cannot meet the latency budget on edge hardware.

**Sensors that only speak DDS:** add a small adapter that converts DDS into NATS at the site edge. We do not run DDS as the main bus.

## Sizing example (to confirm per site)

500 tracks × 10 updates/s × ~200 bytes ≈ 1 MB/s → 72 h ≈ **260 GB** of encrypted buffer per site before compression. Larger sites scale linearly, with 5,000 tracks being the system-wide baseline (3.4).

## To verify in a Sprint 1 spike (before Edge Node stories start)

1. A leaf node keeps serving local publishers and subscribers while the hub link is cut, then mirrors to the core in order.
2. p99 publish-to-deliver latency on edge hardware leaves room inside the 50 ms budget.
3. TLS private keys can stay in the HSM/TPM (PKCS#11), so no key file sits on disk.
4. Revocations are applied before replay (ties to A-7 and TC-G-01).

## Spike results (E-3, #62 — Sprint 2, 2026-11-23)

Tests: `crates/bus/tests/spike.rs`. Each test starts a real NATS hub (core, JetStream domain `core`) and a leaf node (edge site, domain `edge`), both requiring mutual TLS with certificates from the E-1 test CA. NATS server v2.12.1, pinned and checksum-verified. Client: `async-nats` 0.53 (rustls).

| Spike item | Result |
|---|---|
| 1. Leaf keeps serving while cut off, then mirrors in order | **Proven.** 50 messages mirrored, hub stopped, 100 more stored at the edge while cut off, hub restarted: the core mirror holds all 150 in order, no gaps, no duplicates |
| 2. p99 latency inside the 50 ms budget | **Proven on one host.** Edge → core over the mTLS leaf link, 2,000 messages, 8 runs: p50 ≈ 0.6 ms, **p99 1.0 – 4.9 ms**, worst single message 39 ms. Real backhaul adds its own network delay; re-measure on edge hardware with the real link before Edge Node stories close |
| 3. TLS private keys stay in the HSM/TPM | **Not proven by this spike.** The NATS server and the Rust client both read their key from a PEM file. Needs its own story (NATS server PKCS#11 support, or a TPM-sealed key). Until then, edge key files must be owner-only and on encrypted disk |
| 4. Revocations applied before replay | Not in scope here: A-6 (push) and A-7a (reconnect) |

**mTLS:**

| Client | Result |
|---|---|
| Valid test card | Connects to hub and leaf; messages flow edge → core |
| No certificate | Refused |
| Plain text (no TLS) | Refused |
| Expired certificate | Refused |
| Certificate from another CA | Refused |
| **Revoked certificate** | **Accepted.** NATS TLS checks chain and dates, not a revocation list (it supports OCSP, which needs a responder we do not run) |

**Finding for A-6:** the transport does not refuse revoked certificates, so revocation must be enforced above it. A-6 pushes the signed revocation list and the edge refuses revoked credentials; a test (`finding_revoked_certificate_is_not_refused_by_tls_alone`) will fail if NATS ever starts refusing them, so this note stays true. An OCSP responder at the core is an option to weigh later.

**Container note:** the story asked for NATS "in a container". This workspace has no Docker daemon, so the tests start the official `nats-server` binary, pinned and checksum-verified, the same way locally and in CI. The official `nats` container image runs the same binary.

**Verdict:** NATS + JetStream stays the choice. The latency budget has large headroom on one host; the Zenoh fallback is not needed on current evidence.

## Security traffic on its own link (A-6, #28 — Sprint 2, 2026-11-23)

NATS has no priority inside one connection: a revocation sent on the same link as a telemetry flood waits behind it in the same TCP buffer. So "revocations ahead of telemetry" (DD-01 §1) is done with **two leaf-node links per edge, one per account**:

```text
  edge leaf ── SEC link (security account: revocation lists, acknowledgements) ──► core hub
           └─ TEL link (telemetry account: tracks, health)                     ──►
```

- Each link and each client has its own certificate, mapped to its account by the server (`verify_and_map`). A telemetry client cannot see, or publish on, a security subject (tested).
- Measured (`crates/revocation/tests/push.rs`, one host): with about 1.8–2.1 Gbit/s of telemetry in both directions, 20 revocations each ended the revoked session at the edge in **≤ 200 ms** worst case over 6 runs (budget 1 s). Evidence: `target/evidence/a6-revocation-under-load.json`, kept as a CI artifact.
- For production, the security link should also get network priority (DSCP marking on the backhaul). That is infrastructure work, not yet a story.

## Decision

- [x] Product Owner approved the recommendation as written (2026-11-16): **NATS + JetStream**, leaf node with its own JetStream domain at each edge site, 3-node cluster at each core. Zenoh stays the fallback if the Sprint 1 spike misses the latency budget.
