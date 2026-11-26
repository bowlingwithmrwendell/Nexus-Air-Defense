# ADR-008 — Track message keys: shared per-edge keys in both key stores

**Story:** N-4 (#206, tasks #224, #225) · **Status:** PROPOSED — for Product Owner review · **Date:** 2026-11-26
**Blueprint:** FR-1.3, 3.1 · **Builds on:** ADR-002 (mTLS bus), ADR-003 (key store), E-2 (#59)
**Rules applied:** free tools only · fail closed · keys never leave the key store · no new crypto library (G-2 R-2)

## The problem

The blueprint names the protection: `signature_hmac` on every track message (HMAC) and an AES-256-GCM payload. Both are **shared-key** schemes. The edge that seals a message and the core that opens it must hold **the same two secret keys**. With signing keys (E-2) only the public half travels; here nothing can travel, so this ADR decides how the same secret gets into two key stores.

```text
            edge EDGE-US-SW-04 key store            core key store
            ┌──────────────────────────┐            ┌──────────────────────────┐
            │ nad-link-EDGE-US-SW-04-  │  same key  │ nad-link-EDGE-US-SW-04-  │
            │   v1-hmac  (384-bit)     │◄──────────►│   v1-hmac                │
            │   v1-aes   (256-bit)     │  ceremony  │   v1-aes                 │
            └────────────┬─────────────┘            │ nad-link-EDGE-US-SW-05-… │  one pair
                         │ seal                     │ nad-link-EDGE-US-NE-01-… │  per edge
                         ▼                          └────────────▲─────────────┘
                  envelope ═══ mTLS bus (NATS) ═══════════════════┘ open
```

## Decision

1. **One key pair per edge**, never shared between edges: an HMAC-SHA-384 key and an AES-256 key, labelled `nad-link-<edge id>-<key id>-hmac` and `…-aes`. A compromised edge exposes only its own tracks, and the core refuses anything it sends in another edge's name (`EDGE_MISMATCH`, and the AES-GCM tag binds the envelope's edge and key id).
2. **Both keys are sensitive and non-extractable** in both stores. Every HMAC and AES-GCM operation runs inside the store (PKCS#11, `cryptoki`, already vetted for E-2). No new cryptography library.
3. **Key ceremony** (field): the keys are generated on an offline key-loading device, which wraps them under each store's own import key and loads them into the edge's YubiHSM and the core's HSM, under two-person control, with an audit record. The keys are then marked non-extractable and the device is wiped. The detailed procedure comes with deployment; it needs the YubiHSM's import mechanism confirmed (open item 1).
4. **CI and development:** the edge and the core use the same SoftHSM token, so `LinkKeys::generate` makes the keys once and both sides find them by label. Each test run uses a fresh key id.
5. **Rotation:** the core can trust several key ids per edge at once. A new key id is loaded alongside the old one, the edge switches, and the old one is removed. Key id is in the envelope and the AES-GCM additional data.

## The message

```json
{ "envelope": "nad.track-envelope.v1", "edge_id": "EDGE-US-SW-04", "key_id": "v1",
  "sealed": "<base64: 12-byte nonce ‖ AES-256-GCM ciphertext ‖ 16-byte tag>" }
```

- `signature_hmac` = HMAC-SHA-384 over the message **without** that field, as canonical JSON (sorted keys, no spaces; the same function the security log hashes). 96 hex digits, as `telemetry.track.v2` requires.
- The plaintext is the signed message, canonical JSON. The nonce is 96 bits from the key store's random generator.
- Additional data: `nad.track-envelope.v1|<len>:<edge id>|<len>:<key id>`.
- Subject: `nad.track.<edge id>`.

## What the core refuses (each refusal is a `security.audit.v1` DENY, the message is dropped)

| Code | Meaning |
|---|---|
| `MALFORMED_ENVELOPE` | Not an envelope this core reads |
| `UNKNOWN_EDGE` | No keys for that edge |
| `UNKNOWN_KEY` | Known edge, key id not held |
| `BAD_TAG` | AES-GCM check failed: changed, wrong key, or moved to another edge's envelope |
| `MALFORMED_MESSAGE` | Decrypted, but not a well-formed track message |
| `BAD_SIGNATURE` | HMAC does not match |
| `EDGE_MISMATCH` | Message names a different edge than its envelope |
| `TOO_OLD` | Older than 73 h (the 72-hour buffer, N-5, plus an hour) |
| `FROM_FUTURE` | More than 5 s ahead of the core's clock |
| `REPLAYED` | That edge's event_id was already accepted |

The core remembers accepted event ids for 73 hours and then forgets them; anything that old is refused as too old, so forgetting lets nothing back in.

## Not decided here

- **Containment on bad messages.** Blueprint 4.4 lists "failed verification" as a containment trigger (A-10). N-4 refuses and audits; it does **not** quarantine an edge for a bad message, because a single corrupted message would otherwise cut a site off. Proposal for the PO: trigger containment on a burst of `BAD_SIGNATURE` or `EDGE_MISMATCH` from one edge (a tag error alone can be line noise). Needs your decision before it is built.
- **Audit flood.** Every refusal is audited, as the story asks. A hostile flood of junk would flood the security log too. Rate-limiting or summarising repeated refusals is a candidate for N-9 (capacity).

## Open items

1. **YubiHSM 2:** confirm it can import wrapped HMAC and AES keys as non-extractable, and which error it returns for a bad GCM tag. SoftHSM 2.6.1 returns `CKR_GENERAL_ERROR` rather than the standard `CKR_ENCRYPTED_DATA_INVALID`; the code refuses on either.
2. **Replay memory at scale:** 5,000 tracks at 10 Hz for 73 hours is far more event ids than the core can keep in memory. N-6 (replay on rejoin) and N-9 (5,000 tracks) must replace the in-memory set with a per-edge high-water mark or a persistent store. The rule (refuse a repeat) stays.
3. **Story text:** the acceptance criteria name `telemetry.track.v1`; the message is now `telemetry.track.v2` (PO decision at N-2). Same fields for signing.

## Product Owner review

- [ ] One key pair per edge, shared only between that edge and the core
- [ ] Key ceremony approach (offline device, wrapped import, two-person control)
- [ ] Refusal list and the 73 h / 5 s time limits
- [ ] Containment on bad messages: not in N-4; proposal above for later
