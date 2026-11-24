# ADR-004 — Where the WORM security log lives

**Story:** E-5 (#63) · **Status:** ACCEPTED — 2026-11-24, Product Owner · **Date:** 2026-11-23
**Depends on:** ADR-002 (NATS + JetStream), ADR-003 (HSM/TPM keys) · **Needed by:** A-9 and every story whose acceptance criteria say "logged"
**Rules applied:** Strict access by default · free tools only · air-gapped · checked against vendor documentation and a real server (G-2 R-1)

## What it must satisfy

| Need | Source |
|---|---|
| Every sign-in, co-sign, grant, denial and control action is written to the permanent security log | Principle 5, A-9 |
| Intrusions write **immutable WORM** security logs | FR-3.3 |
| Records are `security.audit.v1` (the schema allows no extra fields) | Blueprint 3.3 |
| An edge works **cut off for up to 72 hours** and must keep logging | Architecture 4.1 |
| On reconnect, nothing logged while isolated is lost | DD-01 §7 (flag `REVOKED_WHILE_ISOLATED`) |
| Audit trail test: a valid event is written, **an edit is rejected** | TC-4.4-08 |
| **Retention period** | **Not stated in the blueprint — Product Owner decision below** |

## The honest limit first

No free option makes a log impossible to destroy for someone with **root on the box or the disk in their hands**. Every option below can be removed that way. What we can promise is:

1. **Tamper-evident:** any edit, deletion or reordering is *detected* (hash chain + signed checkpoints).
2. **Not editable through any normal interface,** even by an administrator of the service.
3. **A second copy elsewhere:** the core holds a mirror of every edge's log, so destroying an edge's copy does not destroy the record.

While an edge is isolated (up to 72 h), only points 1 and 2 hold; point 3 catches up on reconnect.

## Options (all free)

| | A. Hash-chained append-only files | B. JetStream stream with deny-delete | C. Object storage with object lock |
|---|---|---|---|
| **How it works** | One file per day, opened append-only; Linux `chattr +a` | A JetStream stream with `deny_delete` and `deny_purge` | S3 bucket with Object Lock in COMPLIANCE mode |
| **Vendor documentation** | `chattr(1)`: a file with `a` "can only be opened in append mode for writing"; only root or `CAP_LINUX_IMMUTABLE` can set or clear it | docs.nats.io, streams: DenyDelete "restricts the ability to delete messages from a stream via the API"; DenyPurge the same for purge; both **not editable** after creation | AWS / Red Hat Ceph docs: in COMPLIANCE mode a locked version cannot be overwritten or deleted by any user |
| **What we tested** (this PR) | ext4: append works; overwrite, delete and truncate refused, **even for root**; root **can** clear the flag | NATS 2.12.1 (`crates/bus/tests/worm.rs`): message delete and purge refused, even for the account admin; flags cannot be switched off; **the whole stream can still be deleted** by an unrestricted user, so account permissions must forbid it (tested) | Not tested (see "Why not C") |
| **Air-gapped edge** | Yes: local disk only | Yes: the edge already runs NATS (ADR-002) | Needs another server at every edge |
| **72 h isolation** | Yes | Yes | Yes, if run at the edge |
| **Gets to the core** | We would have to build file shipping | **Already proven:** edge stream mirrored to core in order after a cut (E-3, `leaf_keeps_serving_while_cut_off_then_core_mirrors_in_order`), on the security link (A-6) | Replication setup per site |
| **Retention** | Our own rotation job | `max_age` on the stream; editable, but deletes only by age | Retention per object; cannot be shortened in COMPLIANCE |
| **Integrity check** | Recompute the chain | Recompute the chain; stream sequence numbers show gaps | Object checksums; no ordering |
| **Root on the host** | Can clear `+a`, then edit | Can stop NATS and edit the store files | Can delete the server's disks |
| **New software / cost** | None / $0 | None (NATS already chosen) / $0 | New service per site / $0 software, more hardware |

**Why not C.** MinIO, the usual free choice, is no longer a safe base: its open-source edition went into maintenance mode in December 2025, ships as source only, and its README now says it is no longer maintained (AGPL licence as well). Ceph RGW supports Object Lock, but it is a full storage cluster, too heavy for an edge site. Object lock is worth revisiting **only at the core**, and only if a customer or regulator requires WORM *media*.

**Also looked at:** systemd-journald Forward Secure Sealing (free, built in). It seals the host's whole journal rather than our `security.audit.v1` records, and the verification key must be kept off the host. A good extra layer for host logs; not the security log itself.

## Recommendation

**B (JetStream, deny-delete) for storage, plus a hash chain inside every record, at the edge and at the core.**

```text
 EDGE (may be cut off ≤ 72 h)                         CORE
 service ─► record envelope ─► SECURITY_AUDIT stream   SECURITY_AUDIT_FROM_<edge>
            seq, prev_hash,    deny_delete + deny_purge  mirror, in order (E-3)
            event (audit.v1),  encrypted disk            deny_delete + deny_purge
            hash               ═══ security link (A-6) ═══►  3 replicas
            every N records: checkpoint signed by edge HSM/TPM key (ADR-003)
```

1. **Record envelope.** `security.audit.v1` events stay exactly as the schema says. Each is wrapped: `{seq, prev_hash, event, hash}`, where `hash = SHA-256(prev_hash ‖ canonical event)`. Every N records (and on islanding and reconnect), a **checkpoint** `{seq, hash}` is signed by the node's key-store key (E-2), so a person with root cannot rebuild a valid chain after editing.
2. **Edge storage.** Stream `SECURITY_AUDIT`, file storage, `deny_delete`, `deny_purge`, no rollup, on an encrypted filesystem (NATS itself recommends filesystem encryption over its own). The logging service's account may **only append**: stream delete, purge, message delete and update are denied by account permissions (tested). Only a break-glass admin account, itself logged, can manage the stream.
3. **Core copy.** A mirror per edge over the **security link** (A-6), so audit traffic never waits behind telemetry, with the same deny flags and 3 replicas. A missing range shows up as a sequence gap.
4. **Integrity check (TC-4.4-08).** A verify tool walks the chain, checks every checkpoint signature against the node's public key, and compares edge and core copies. There is no edit operation in JetStream at all (a message can only be deleted, which is denied). A file-level edit breaks the chain and is **reported, not silently accepted**.
5. **Retention.** `max_age` = the period you choose below, at the core. The edge keeps records for at least **72 hours *and* until the core has confirmed them**, whichever is longer, so an isolated edge never ages out unmirrored records.

### Sizing example for 72 hours of isolation (assumption, to confirm per site)

| Assumption | Value |
|---|---|
| Size of one wrapped record | about 0.8 KB |
| Sustained security events, busy site | 10 per second |
| 72 hours | 10 × 3,600 × 72 = 2,592,000 records ≈ **2.1 GB** |

Even at ten times that rate, 72 hours fits on about 21 GB of the edge's encrypted disk.

## Retention and audit requirements (G-6)

| Requirement | Where it is met |
|---|---|
| Every decision recorded | A-9 writes every `security.audit.v1` event to `SECURITY_AUDIT` |
| Kept while isolated | Edge stream, ≥ 72 h and until mirrored |
| Tamper-evident | Hash chain + HSM/TPM-signed checkpoints |
| Not editable | No edit API; delete and purge denied and not switchable off; logging account append-only |
| Second copy | Core mirror per edge, 3 replicas |
| Retention period | **Your decision** (below) |
| Who may read | Security Operations role only (to define in A-9) |

## Consequences

- A-9 builds the record envelope, the checkpoint signer, the stream setup and the verify tool. No new dependency: NATS (ADR-002) and the key store (E-2) are already in place.
- `crates/bus/tests/worm.rs` keeps the vendor claims honest. If NATS changes how deny-delete or stream delete behaves, CI fails.
- Physical and root-level protection rests on things already planned: encrypted disks, device posture (E-6), and no interactive root logins at the edge.

## Decision (Product Owner)

- [x] **Storage:** B, as recommended: JetStream stream with deny-delete and deny-purge, hash chain with HSM/TPM-signed checkpoints, core mirror per edge
- [x] **Retention at the core:** **3 years** (`max_age`). The edge keeps records ≥ 72 h and until the core has confirmed them
- [x] **Object-lock archive at the core:** not now; revisit only if a customer or regulator requires WORM media

> **Record note (2026-11-24):** this ADR merged on 2026-11-23 (#121) with these boxes empty, although E-5's acceptance criteria asked for the decision in the same PR. The Product Owner decided on 2026-11-24 by accepting the recommended defaults. This note records that order rather than rewriting history.
