# ADR-001 — Languages and runtimes for edge, core and console

**Story:** F-1 (#19) · **Status:** ACCEPTED — 2026-11-16, Product Owner (merged PR #38) · **Date:** 2026-11-16
**Rules applied:** Strict access by default · free-tier tools only · everything must build and run air-gapped

## What we must satisfy (from `Architecture.MD`)

| Component | Hard limits that drive the language choice |
|---|---|
| **Edge node** | Kalman filtering + anomaly detection ≤ 50 ms (FR-1.2); islanding ≤ 100 ms (4.1); standby takeover ≤ 150 ms with 50 ms heartbeats (4.2); mTLS with HSM/TPM keys, AES-256-GCM (FR-1.3); tracking never stops |
| **Command core** | Raft consensus, RPO 0, RTO ≤ 5 s, write-commit ≤ 50 ms (4.3); 5,000 concurrent tracks baseline (3.4); ML inference for trajectory and health prediction (FR-2.1, FR-2.2) |
| **Operator console** | Dark tactical display updating ≥ 10 Hz (FR-4.1); Advisory / Caution / Warning alerts with single-action acknowledgment (FR-4.2); read-only and card + co-sign flows |
| **All** | Air-gapped builds; no cached credentials; WORM audit trail; memory-safety expected for new defense software (CISA/NSA, June 2025) |

## Options

### Edge node

| | **A. Rust** | B. C++ | C. Go |
|---|---|---|---|
| Timing | No garbage collector, so no collector pauses inside the 50 ms budget | No collector | Concurrent collector; pauses are short but not guaranteed, which adds jitter |
| Memory safety | Safe by default (compile-time ownership checks) | Not memory-safe by default; agencies ask for a memory-safety roadmap | Memory-safe |
| HSM/TPM, mTLS | `cryptoki` (PKCS#11), `rustls`, `tss-esapi` (TPM 2.0) | Mature (OpenSSL, PKCS#11) | Good (`crypto/tls`, PKCS#11 wrappers) |
| Air-gapped build | `cargo vendor` copies every dependency into the repo | Manual dependency management | `go mod vendor` |
| Cost | Free | Free | Free |
| Hiring | Smaller pool | Large pool | Large pool |

### Command core

| | **A. Rust** (same as edge) | B. Go | C. Java / Kotlin |
|---|---|---|---|
| Fit | One language and toolchain for both tiers; shared crates for `telemetry.track.v1`, mTLS and audit events | Most battle-tested Raft library (etcd `raft`) and simple concurrency | Mature, but a JVM adds memory and collector tuning |
| Raft | `openraft` (younger than etcd's) | etcd `raft` (production-proven) | Apache Ratis |
| Memory safety | Yes | Yes | Yes |
| Trade-off | Fewer engineers; a younger Raft library | Second language and toolchain to secure and review | Heaviest runtime |

### Operator console

| | **A. TypeScript web UI in a locked-down kiosk browser** | B. Tauri (Rust + system webview) | C. Qt (C++) |
|---|---|---|---|
| ≥ 10 Hz display | Canvas / WebGL rendering handles it easily | Same rendering, packaged as a desktop app | Native, very fast |
| Security | Served only from the edge/core over mTLS; no internet, no CDN; kiosk mode blocks other sites | Smaller attack surface than a full browser | Not memory-safe by default |
| Cost | Free | Free | Free under LGPL, with licence obligations; commercial licence is paid |
| Air-gapped | All npm packages mirrored offline | Same plus Rust crates | Offline installer needed |

### Shared runtime choices (all options)

- **Operating system:** hardened Linux. Edge hosts use the real-time (PREEMPT_RT) kernel to keep timing predictable.
- **ML inference:** models trained offline in Python, exported to ONNX, and run in-process with ONNX Runtime (Rust bindings). No Python in the runtime path.
- **Test harness:** stays Python, unchanged; services plug in through `target.py` (F-5).

## Recommendation

| Component | Choose | Why |
|---|---|---|
| Edge node | **Rust** | Meets the 50 / 100 / 150 ms limits with no collector pauses, is memory-safe, and has the HSM/TPM and mTLS libraries we need |
| Command core | **Rust** | One toolchain, one security review, shared schema and crypto code with the edge. If the `openraft` spike in Sprint 1 misses the 50 ms write-commit limit, fall back to **Go + etcd raft** for the consensus store only |
| Operator console | **TypeScript web UI in a kiosk browser** | Easiest way to hit ≥ 10 Hz with a dark tactical theme; served only over mTLS from our own nodes; free |
| Harness / ML training | **Python** (unchanged) | Already holds the 59 tests; training stays offline |

**Budget note.** Upstream Rust is free and open source. A safety-qualified Rust compiler (Ferrocene, TÜV SÜD-qualified to IEC 61508 SIL 3) exists at about €25 per seat per month. We do **not** buy it now; we add it only if a customer requires a qualified toolchain.

## Consequences

- F-4 repo layout: a Rust workspace (`services/edge`, `services/core`, `crates/schemas`, `crates/security`), a `console/` TypeScript app, and `test-harness/` unchanged.
- F-6 CI: add `cargo build`, `cargo test` and `cargo audit` (vulnerability check), plus a console build, running on pull requests only to stay inside the free Actions allowance.
- Sprint 1 spike: measure `openraft` write-commit latency against the 50 ms limit before the core consensus story starts.
- Air-gapped: dependencies are vendored into the repo and checked by CI.

## Decision

- [x] Product Owner approved the recommendation as written (PR #38, 2026-11-16): Rust for edge and core, TypeScript console in a kiosk browser, Python unchanged for the harness and ML training.
