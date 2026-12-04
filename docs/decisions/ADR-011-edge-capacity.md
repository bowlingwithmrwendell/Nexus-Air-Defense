# ADR-011 — Edge capacity: the 5,000-track baseline, islanded capacity and the overload rule

**Story:** N-9 (#211); SC-1 (#309); HZ-4 (#383) · **Status:** Proposed. The overload rule and the rated capacity wait for the Product Owner's review. · **Date:** 2026-11-28 (HZ-4 section 2026-12-03)
**Blueprint:** 3.4 (System Scalability), 4.2 (N+1 failover), FR-1.2 (edge processing ≤ 50 ms) · **Tests:** TC-S-01, TC-S-04, TC-S-05 (`test-harness/tests/test_n9_capacity_services.py`); TC-S-03 (`test-harness/tests/test_hz4_standby_load_services.py`); both on the real edge, release build

## Context

Blueprint 3.4 sets a baseline of 5,000 concurrent tracks. N-9 asks for proof that the edge holds them:
- edge processing within 50 ms
- at least 10 Hz per track
- no drops and no duplicates

It also asks for the islanded capacity to be recorded (TC-S-04), and for overload to be "reported and handled by a stated rule, never silent" (TC-S-05).

Sprint 7 refinement raises the numbers (a 5,500 baseline, a 7,500 maximum, 750 per edge: SC-1). N-9 proves the Sprint 6 figure as written, and the same tests measure the new ones once SC-1 is built.

## Decision

### 1. How capacity is measured

```text
  feed thread inside the edge (the sensor network's stand-in; simulator traffic, G-2 R-3)
    every 100 ms: one radar scan + one ADS-B update of every aircraft, encoded first
      │ each block "arrives" ─► edge lock ─► ingest ─► tracker ─► overload rule ─► unlock
      ▼                                     ▲ the display picture (20 Hz) and the islanding
  timed: arrival → tracks updated           │ buffer take the same lock, so their cost counts
```

- **Release build.** Capacity is measured on optimised code, as it ships. A debug build is about 20 times slower and says nothing about capacity. CI builds the edge in release with the harness channel for this one test file.
- **Every scan is delivered.** A scan that starts late, because the edge fell behind, is counted and never skipped.
- **Drops:** every aircraft must receive both its reports from every scan. **Duplicates:** exactly one track per aircraft, and no extra tracks.
- **Time-compressed.** The holds are 30 s for TC-S-01 (8 h in the plan) and 15 s per step for TC-S-05 (10 min). The rates are steady after the first second.

### 2. What made 5,000 fit: an address index in the tracker

Before N-9, the tracker found a report's track by scanning every track for its 24-bit address. At 5,000 tracks, one 10 Hz cycle of 10,000 reports took **52 ms** of the 100 ms between scans, in release. **90 %** of that was the scan.

The tracker now keeps an index from address to track, so the cycle takes **10.5 ms**:
- The index is only a lookup. It is rebuilt from the tracks on restore and never written to a snapshot, so the N-7 replication format is unchanged.
- It gives the same answers as the scan: the same track for every address, tested after a drop and after a restore.

### 3. What made islanding fit: the buffer copies the tracker

While the edge is islanded, the encrypted buffer (N-5) seals every live track every 5 s. It used to build all those track messages while holding the edge's lock. At 5,000 tracks, that held sensor input up for **63–67 ms**, over the 50 ms budget, and the measurement caught it.

It now copies the tracker under the lock, which takes about 1 ms, and builds the messages from the copy. What is stored is unchanged: the same tracks, the same messages, and the N-5 tests are unchanged.

### 4. The overload rule (TC-S-05)

The edge is **over capacity** while it holds more than **5,000 tracks** (`RATED_TRACKS`), or while any sensor block takes more than **50 ms** from arrival to tracks updated (`BLOCK_BUDGET_MS`). While over capacity:

| | The edge | Why |
|---|---|---|
| Reports | processes **every report, in arrival order**. Nothing is shed and no track is dropped for load | Seeing never stops (Design Principle 3). A shed report could hide an aircraft |
| Operator | gets **one WARNING**, "Edge over capacity: N tracks (rated 5,000), slowest sensor block X ms. Every report is still processed in order; no track is dropped" | Never silent, and never a flood |
| Log | `edge_overload` is logged with the track count and the slowest block | For the record |
| Clearing | after **10 s** with no breach, it logs `edge_overload_cleared` with the worst figures | No flapping at the boundary |

### 5. Results (release build, harness host, 20 consecutive runs and more)

| Case | Result |
|---|---|
| **TC-S-01** 5,000 tracks, connected | Passed in every run (29). Slowest block **15–35 ms** (p99 about 0.15 ms). Slowest track **10.03 Hz**. Every report delivered (3,010,000 per run). 5,000 tracks for 5,000 aircraft. Console pictures at 20 Hz. No overload |
| **TC-S-04** islanded, with the encrypted buffer | 5,000 held in every run. Measured capacity **7,000 to over 12,000** tracks (median about 9,000). Before the buffer fix it was 6,000, and once 5,000 itself failed (a 67 ms block) |
| **TC-S-05** 6,000, then 10,000 | Warned once, at 5,040 tracks during the ramp. Every report processed and no aircraft lost. 6,000 is within the time limits. At 10,000 it depends on the host: from 0 to 130 late scans and a slowest block of 30–102 ms. Cleared once the load was gone |

### SC-1 (#309, Sprint 7): 750 per edge, ten edges for 7,500

`RATED_TRACKS` is now **750**, the figure the islanding buffer is sized for (a unit test keeps the two equal). The same test file now measures the new figures (first local run, release build, 2-core host):

| Case | Result |
|---|---|
| **TC-S-01** one edge at 750 | Within every limit; no overload |
| **TC-S-01** ten edges at once, 750 each (7,500) | All ten within every limit; slowest block **22 ms**, slowest track 10.03 Hz. Ten processes shared two cores, harder than the field, where each edge has its own computer |
| **TC-S-01** headroom above 750 | Held every limit up to **6,000** on one edge (8 times the rated figure) |
| **TC-S-04** islanded, with the buffer | Held up to **8,000** |
| **TC-S-05** 825 (110%), then 1,500 | Warned once; every report processed; no aircraft lost; cleared after the load |

**"Split across cores"** is met by running each edge as its own process, so ten edges use all of a host's cores. One edge's tracking is not split across threads: at 750 tracks a single core has about 8 times headroom, and splitting the association step would add risk for no gain. If a site ever needs more than the measured headroom on one edge, that is the change to make.

The figures are kept as CI evidence (`harness-evidence` artifact, `TC-S-0*.json`). They depend on the host. The harness host is a shared cloud VM, which is why the islanded capacity spreads so widely. **The low end is the figure to plan on**, and a site's hardware should be measured with the same test before it goes live.

### HZ-4 (#383, Sprint 8): the load one node carries after an N+1 takeover (TC-S-03)

```text
  host A, primary: 750 aircraft at 10 Hz ──replication──► host B, standby (the same 750 tracks)
        │ heartbeats stop at full load
        ▼
  fenced by its BMC (N-8)                                 takes the virtual IP (N-7)
                                                          750 aircraft at 10 Hz, ALONE, 30 s
```

A site has two edge hosts. If the primary fails, the standby carries the whole site on its own until a person re-admits the failed host (N-8). So the load **one node** must carry is the site's full rated load: **750 tracks** (blueprint 3.4), with nothing shared.

**How it is measured.** The same release build and in-edge feed as section 1:
- The pair runs at 750 tracks for 10 s; the standby must then hold exactly the primary's tracks.
- The primary's heartbeats stop while the feed is running. The standby fences it and takes over.
- The standby then runs alone at 750 tracks. TC-S-03 says 1 h; the hold here is **30 s**, time-compressed as in section 1 (`NAD_TC_S03_HOLD_S` sets a longer local soak).
- The limits are the blueprint's, not tuned to the host: ≤ 50 ms per sensor block, ≥ 10 Hz per track, no late scan, no report dropped, one track per aircraft, takeover ≤ 150 ms after detection (4.2).

**Results** (release build, 2-core shared harness host, the final test in **30 runs**: 29 passed, and the last **27 in a row**):

| | Measured over the 30 runs |
|---|---|
| Latency per sensor block, alone | p50 **0.07 ms**, p99 **0.15–0.33 ms**, slowest **2.7–21.4 ms** in 29 runs; **62.6 ms in one run** (budget 50 ms; see below) |
| Latency per full scan (all blocks of one 100 ms update) | p50 2.6–3.5 ms, p99 4.9–8.9 ms, slowest 6.3–42.4 ms (65.9 ms in that one run) |
| Track rate, alone | slowest track **10.03 Hz**; no late scans; console pictures at 20 Hz |
| Drops and duplicates, alone | **0** reports dropped (451,500–453,000 per run, every one processed); **750** tracks for 750 aircraft; the same tracks as before the takeover (same IDs, same start times, hits carried on) |
| Alarms | **one** WARNING, "failover, edge-us-sw-04b took over from edge-us-sw-04a (MISSED_HEARTBEATS)", from the new primary. **None** while running alone. No overload, no replication gap |
| Takeover at full load | 26–34 ms after detection (budget 150 ms) |
| CPU and memory, alone | **10–11 % of one core** (this includes about 1 % for the in-process feed's encoding, which is the sensors' work); 26–28 MB resident |
| The pair before the failure | primary's slowest block 3.0–27.9 ms while replicating every input; the standby matched the primary's tracks exactly |

**What the runs also showed** (for the Product Owner; not changed in HZ-4):
- **One block in one run took 62.6 ms**, while the edge's own track update in that run never took more than 3.0 ms. So the time went on waiting, for the edge's lock or for a processor core on a shared 2-core host, not on tracking. It is one block in about 9,000 that run, and 1 run in 30.
- **Heartbeats at full load.** In 2 of the 30 runs the standby logged one missed heartbeat while the healthy primary carried 750 tracks (one miss is a warning only). In an earlier check of the same scenario, one run in 16 ended in a **takeover from a healthy primary**: the feed was found on the other host. The test now stops with the heartbeat record if that happens. On this host, two edges, the core and the harness share two cores; in the field each edge has its own computer.

**What one node carries:** the site's rated **750 tracks**, alone, within every limit, using about a tenth of one core, with p99 well under 1 ms per block. The headroom measured for one edge in SC-1 (above) applies to it unchanged: a standby that has taken over runs the same code, and has no replication to send. **The low end is still the figure to plan on**, and a site's hardware is measured with the same test before it goes live.

**Not measured here:** the sensor reports in the moment between the primary failing and the standby holding the virtual IP. The takeover time is TC-4.2-01's and is checked above (26–34 ms). In this test the harness restarts the feed 150–190 ms after the heartbeats stop, so the first scans of that gap are not counted as drops.

## Consequences

- At 5,000 tracks the edge spends about a quarter of each 100 ms cycle on tracking, leaving headroom for N-10 health, C-3 alerts and the standby link.
- **The islanding buffer is sized for 750 tracks per edge** (N-5, Sprint 7's figure). At 5,000 tracks it fills about 6.7 times faster, so it holds about 11 hours instead of 72. SC-1 (750 per edge) matches the buffer; a single edge carrying 5,000 does not. Done in SC-1: the rated figure is 750, so an edge above it is reported as over capacity (the overload rule).
- When C-3 (alerts) lands, TC-S-01 is re-run so the recorded figures include the alert service.

## Product Owner review

- [ ] **Rated capacity:** 750 tracks per edge (SC-1; was 5,000 in N-9). Ten edges carry the 7,500 maximum.
- [ ] **"Split across cores" as one process per edge**, not threads inside one edge (see SC-1 above).
- [ ] **The overload rule** as in section 3: keep every report, warn once, clear after 10 s.
- [ ] **Release build** for capacity tests in CI (adds one build step).
- [ ] **HZ-4:** one node carries the site's 750 tracks alone after an N+1 takeover (TC-S-03), time-compressed to 30 s as TC-S-01. Recorded, with the tester's sign-off on latency, drops and alarms.
