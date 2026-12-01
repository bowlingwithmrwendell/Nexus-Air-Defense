# ADR-015 — Batched track envelopes and parallel core intake

**Story:** SC-2 (#313) · **Status:** Proposed with the PR · **Date:** 2026-11-29
**Blueprint:** Section 3.4 (5,500 baseline, 7,500 maximum, 750 per edge) · **Tests:** `crates/uplink/tests/scale.rs`, `crates/uplink/tests/wire.rs`, `crates/track-link/tests/link.rs`

## Context

ADR-014 sealed every track on its own. Measured on the CI host, the core opens about 15,000 single envelopes a second through the key store. 7,500 tracks at 10 Hz is 75,000 a second, five times that. Parallel key-store sessions were slower, not faster. The Product Owner chose "Batch per update" on 2026-11-29.

## Decision

1. **One envelope per edge per update** (`nad.track-batch.v1`). The edge seals all its tracks for that update together. The sealed payload is an HMAC-SHA-384 tag (48 bytes) followed by the exact JSON body bytes, so no canonical form is needed. The encryption's associated data names the envelope kind, so a batch cannot be opened as a single track or the other way round.
2. **Every check still runs.** Subject, keys, tag, schema of every track, edge match of every track, age, and replay on the batch id (UUIDv7) and on every track's event id. One bad track refuses the whole batch, audited once.
3. **Tracks inside a batch carry `signature_hmac: null`.** The batch tag covers them. Single-track envelopes (ADR-014) are still accepted.
4. **Parallel intake.** The core runs one worker per CPU. Each edge's subject maps to one worker (FNV hash), so one edge's messages stay in order and share one replay state.
5. **Falling behind is visible.** Lag is now minus event time. If lag stays over 1 s for 3 s the core logs `intake_behind` (CAUTION) once, and `intake_caught_up` when it recovers.
6. **Bus payload size.** A full 750-track batch is about 550 KB. The NATS server must allow `max_payload` above 1 MB (CI uses 8 MB).

## Consequences

- One seal and one open per edge per update instead of 750: about 6 ms to seal and 5 ms to open a full batch.
- The schema change touches the edge, the core and the wire format. It is versioned, so older single envelopes still open.
- Production NATS config needs the larger `max_payload` (point 6).

## Product Owner review

- [ ] Batch envelope format `nad.track-batch.v1` (point 1) — schema change
- [ ] One bad track refuses the whole batch (point 2)
- [ ] Behind rule: over 1 s for 3 s (point 5)
- [ ] NATS `max_payload` above 1 MB in production (point 6)
