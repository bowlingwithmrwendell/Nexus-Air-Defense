# ADR-009 — Encrypted track buffer while isolated

**Story:** N-5 (#207) · **Status:** Proposed (Product Owner to accept) · **Date:** 2026-11-28
**Blueprint:** 4.1 (encrypted local ring buffer, 72-hour capacity) · **Builds on:** ADR-003 (key store), ADR-008 (track message keys)

## Context

While an edge is cut off, its track messages cannot reach the core. Blueprint 4.1 says they are kept in an encrypted local ring buffer with 72 hours' capacity and replayed in order on rejoin (N-6). The Product Owner set the overflow rule on 2026-11-25: **keep the newest**, and log every drop with its time range.

## Decision

**What is stored.** Every live track, once per interval, as the **sealed N-4 envelope** the core would have received. N-6 replays exactly these, so the core runs its normal checks (signature, replay, age) on them.

**Encryption at rest.** Each record is encrypted again with AES-256-GCM under a **buffer key** held in the key store. The key never leaves the store. Its label is `nad-buffer-<edge>-aes`.

- It is made at the key ceremony, like the ADR-008 link keys; the harness makes it once in CI and reuses it.
- A key store that holds two keys with one label refuses the label (`AmbiguousKey`). Before this change it silently picked one, and after a restart that could have been a different key from the one that wrote the buffer.

**File format.** The buffer is a directory of segment files, `seg-<first seq>.nadbuf`. Each file is `NADBUF01` followed by records:

```text
 record = length (4) ‖ sequence (8) ‖ nonce (12) ‖ ciphertext of [time (8) ‖ envelope] ‖ tag (16)
 AAD    = sequence
```

Only the length and sequence number are in the clear. Within a segment, each sequence number must be the previous one plus 1. A record that is cut short, fails its check or breaks the sequence ends that segment: the file is trimmed there, and the record is counted, never returned. A segment whose header is damaged is renamed `*.nadbuf.bad` and kept for inspection, never overwritten.

**Size.** A setting per edge: tracks × (72 h ÷ interval) × record size. **The default is 750 tracks per edge (Product Owner, 2026-11-27)**, one record every 5 s, which comes to about 46 GB. The size is set with `NAD_BUFFER_TRACKS`, `NAD_BUFFER_INTERVAL_S` and `NAD_BUFFER_HOURS`, or with `NAD_BUFFER_BYTES`, so a busy site can be given more.

```text
 750 tracks × (72 h ÷ 5 s = 51,840 records each) × ~1.2 KB  ≈  46 GB per edge
```

**Overflow.** The buffer is split into about 32 segments. When it is full, the oldest segment goes, and its record count and time range are logged with a WARNING.

**Failures.** A failed write is logged on every round. It raises at most one WARNING a minute, and it never stops tracking or the display: the buffer has its own thread and holds the tracking lock only to copy the live tracks.

## Consequences

- A power cut can lose the last records written since the operating system last flushed them. Records are not synced one by one, for throughput; this is stated and tested.
- The production edge isn't wired yet; only harness builds run the buffer. This is the same open item as the bus wiring (WIRE-1, Sprint 7 proposal).
- **N-6 (replay):** records are handed out oldest first, only after rejoin and once the core's revocation list is applied (A-7a's `may_replay`). The core's answers are confirmed back, and the position is kept in a small `acked` file, written whole and renamed into place, so a restart resumes after it. Wholly confirmed segments are deleted. A damaged `acked` file means everything is replayed again; the core refuses the repeats as REPLAYED, so nothing is ever skipped.

## Review

- [ ] Product Owner accepts the format, the default size and the key handling
- [ ] Key ceremony (ADR-008) updated to make the buffer key alongside the link keys
