# ADR-014 — The shipped edge and core on the bus

**Story:** WIRE-1 (#303) · **Status:** Proposed with the PR · **Date:** 2026-11-29
**Blueprint:** FR-1.3, FR-1.1, Section 1 (Operating Modes) · **Tests:** `crates/uplink/tests/wire.rs`, `services/core/tests/run.rs`, `services/edge/tests/run.rs`

## Context

N-4 (sealed track messages), N-5 (encrypted buffer) and N-6 (replay on rejoin) were proven only through the test-only harness channel. The binaries that ship never touched the bus. This was an open item from Sprints 5 and 6.

## Decision

1. **One library, `nexus-uplink`, holds the bus path.** `Sender` (edge) seals with N-4 and publishes on `nad.track.<edge>`. `Intake` (core) subscribes to `nad.track.*` and opens each envelope with the N-4 checks. Every connection goes through `nexus_bus::connect` (mTLS). Anything but `tls://` is refused before a socket opens.
2. **The core checks the subject.** An envelope must arrive on its own edge's subject (`Receiver::open_from`). Otherwise it is refused as `EDGE_MISMATCH`, counted and audited, so one edge cannot post as another.
3. **`nexus-core run` and `nexus-edge run`** are the shipped entry points. Settings come from the environment only. Anything missing or wrong stops the node before it listens: settings, signed mode, link keys for its mode, buffer key, feed bindings.
4. **Mode decides the keys** (OP-1, ADR-013). Each node loads its link keys from its own mode's namespace. A training node does not hold operational keys, so it does not start against an operational peer. A message sent across modes fails its tag check (`BAD_TAG`) and is audited.
5. **Delivery is at least once, applied once.** A send waits at most `SEND_TIMEOUT` (2 s) for the server's confirmation. If it is not confirmed, the edge drops that connection and keeps the messages in its buffer. A message that did reach the server just before a cut can arrive again from the buffer. The core refuses it as `REPLAYED`, counted, and it is never applied twice.
6. **Replay first.** When the bus is back, the edge sends the whole buffer, oldest first, before any new track. It deletes records only once the server confirms them.

## Consequences

- The path proven in tests is the path that runs. The harness channel stays for test control only.
- The core still writes its events as JSON lines on standard output. Its own security log comes with Feature 3.
- SC-2 (core intake at 7,500 tracks) builds on `Intake`.
- The buffer and link keys must exist before an edge starts (key ceremony, ADR-008). CI makes them in the test token.

## Product Owner review

- [ ] At-least-once delivery with the core refusing duplicates (point 5), rather than exactly-once on the bus
- [ ] `SEND_TIMEOUT` of 2 s before the edge treats the link as down
