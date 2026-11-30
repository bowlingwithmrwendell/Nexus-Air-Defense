# SP-4 — Core state store and region-to-region replication

**Story:** SP-4 (proposed in the Sprint 8 refinement, 3 points) · **Status:** decided (Product Owner, 2026-11-29: all four decisions approved) · **Date:** 2026-11-29
**Blueprint:** 4.3 (RTO ≤ 5 s, RPO = 0 "via synchronous Raft consensus across core state stores"; degraded when write-commit latency > 50 ms for 10 s) · **Tests it unblocks:** TC-4.3-01, -02, -05, -07
**Measured with:** `docs/spikes/sp4/commit_latency.py` (three local NATS servers, region delays added by a proxy on every route; synthetic payloads only, G-4)

## Question

What should hold the core's state (tracks, audit records, sessions)? And can "zero data loss" (RPO 0) hold across regions without holding writes up, or tripping the 50 ms degraded rule?

## Recommendation in one line each

- **Store:** NATS JetStream streams with 3 replicas. It is already the bus (ADR-002), it runs air-gapped, and it uses Raft. No new product to run.
- **Zero loss across regions needs a third site.** With two regions, any layout either waits on the far region and stops when it's lost (1+2), or doesn't really protect against losing a region (2+1). Three regions, one replica each, gives zero loss and keeps writing when any one region is lost.
- **Cost:** each write waits for the *nearest* other region. Measured: about 14 ms at a 12 ms round trip. That leaves headroom under the 50 ms degraded rule.

## 1. Options compared

| Option | Raft | Already in NAD | Air-gapped | Verdict |
|---|---|---|---|---|
| **NATS JetStream, R3 streams** | Yes (per stream) | Yes, the bus (ADR-002) | Yes | **Recommended** |
| Embedded Raft library (e.g. `openraft`) | Yes | No | Yes | We would write and prove the storage, snapshots and membership ourselves; too much for this |
| Replicated database (e.g. etcd, CockroachDB) | Yes | No | Yes | A second clustered system to run, secure (mTLS, keys) and patch at every core |

JetStream returns a publish acknowledgement only after the stream's leader has the write committed by a quorum of its replicas. That acknowledgement is what "acknowledged write" means in TC-4.3-02.

## 2. What was measured

Each layout: 400 writes of 2 KB, one after another, from a client next to the leader. Three runs; the ranges cover all three.

| Layout (3 replicas unless noted) | Write confirmed in (p50) | p99 | Region B lost → can it still write? |
|---|---|---|---|
| R1, one server (the floor) | 0.2 ms | 0.4–0.5 ms | — |
| R3, all in one region | 0.7–0.9 ms | 1.5–1.9 ms | — |
| **2+1:** two in A, one in B (35 ms away) | 0.7–0.9 ms | 1.9–4.1 ms | Yes, in 1–2 ms |
| **1+2:** one in A, two in B (35 ms away) | **38 ms** | 41 ms | **No: not confirmed after 3 s** |
| **3 regions:** A, B (12 ms), C (35 ms), one each | **14 ms** | 15.5–16 ms | **Yes, in 37–38 ms** (now waits for C) |

```text
 2+1   A ●●   B ●        commit = A's two copies.  Fast, but B can be behind:
                         lose region A and the last writes may exist only in A,
                         and B alone has no majority, so writing stops too.

 1+2   A ●    B ●●       commit needs B.  Every write waits 35 ms.  Lose B → writing stops.
                         (This is the "hold-up" you asked about.)

 3 reg A ●  B ●  C ●     commit = A + nearest of B/C (12 ms).  Lose any one region →
                         the other two still have a majority: writes go on, nothing lost.
```

## 3. Round trips between real regions

For scale, AWS's own published figures (any provider or private fibre will differ; SP-4 used them only to pick test delays):

- Ohio ↔ N. Virginia about 12 ms (AWS, when the Ohio region opened)
- Ohio ↔ Oregon about 68 ms, Ohio ↔ N. California about 52 ms (same source)
- N. Virginia ↔ Oregon about 68 ms (third-party p50)

A rule of thumb from AWS: about 1 ms of round trip for every 100 km.

## 4. What this means for blueprint 4.3

1. **"Synchronous Raft across core state stores" works only with three sites.** With two regions there is no layout that gives zero loss and keeps writing when a region is lost; that is how majority voting works, not a NATS limit. The third site can be small: one replica, no operators. It only votes and keeps a copy.
2. **The degraded rule still fits.** At the 12 ms pair, writes are confirmed in about 14 ms, leaving 36 ms under the 50 ms limit. Pairs more than about 40 ms apart would leave too little room: the nearest other site should be within about 30 ms round trip.
3. **Option C (strict, fall back with a Caution) becomes simpler.** With three sites, losing one region doesn't stop writes, so no fallback is needed for a single loss. Only losing two of three sites stops writes, and then TC-4.3-07 already asks for a safe stop and a P1.
4. **NATS's own guidance** is that streams normally replicate within one cluster and copy to other clusters asynchronously (mirrors), because cross-cluster Raft makes every write wait on the wide-area link. A "stretch" cluster across regions is supported when immediate consistency is required. We need it for RPO 0, and the measured cost is acceptable at the right distances.

## 5. Proposed stories after SP-4

| Story | Change from the refinement |
|---|---|
| CORE-1 Core state with no lost writes (8) | Now names the layout: JetStream R3 stretched over three sites; TC-4.3-02 runs on it |
| CORE-2 Degraded-core rule (5) | Unchanged; the 50 ms rule holds with the nearest site ≤ 30 ms away |
| CORE-3 Failover ≤ 5 s (8) | Unchanged |
| New: **CORE-7 Third site** (3 + 2 = 5) | A vote-and-copy replica site with no operators: config, mTLS, monitoring; TC-4.3-07 with each site lost in turn |

## Decisions for the Product Owner — approved 2026-11-29

1. **JetStream R3** as the core state store.
2. **Three sites** for zero loss across regions (two operating regions and a small third site), instead of two.
3. **Nearest other site within about 30 ms round trip** as a siting rule.
4. Add **CORE-7** (5 points) for the third site.

## Sources

- NATS documentation and Synadia on JetStream clustering, quorum, stretch clusters and mirrors
- AWS News Blog (US East Ohio region launch) and AWS on latency per distance
- Economize Cloud inter-region latency table (N. Virginia ↔ Oregon)
- Measurements: `docs/spikes/sp4/commit_latency.py`, run three times on 2026-11-29
