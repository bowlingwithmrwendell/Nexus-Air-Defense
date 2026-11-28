# Backlog refinement — Sprint 7: from tested system to live operation

**Status:** proposed for the Product Owner (Nov 27, 2026). Nothing here is committed; tasks are created only at Sprint 7 Planning.
**Product Owner input (Nov 27):** *"Focus Sprint 7 on scaling telemetry ingestion … from a pure training simulator into a robust operational overlay … increasing concurrency … refining predictive models … update the architecture documentation to reflect this dual capability."* Answers to follow-up questions: **7,500 tracks maximum**, and **radar and ADS-B are the first live feeds**. Later the same day: **750 tracks per edge**, and **the baseline is never below today's peak**, so it rises from 5,000 to **5,500**, the FAA's count of aircraft in the sky at peak operational times ("go with 281").

## Where we start

The blueprint has always described an operational system: edge nodes at sensor sites, an air-gapped network, a command core. The simulator is the **test harness**. It stands in for real sensors because no real sensor data is allowed in AI-assisted work (G-4 data boundary). So Sprint 7 doesn't switch NAD from simulator to operational. It closes the gaps between what is built and what live operation needs:

```text
 built and tested (Sprints 0–6)        gap for live operation                       proposed story
 ───────────────────────────────────   ──────────────────────────────────────────   ──────────────
 ASTERIX decoding from test blocks ──► live radar/ADS-B feeds over the network       LF-1, LF-2
 harness stand-ins prove each path ──► production edge and core wired to the bus     WIRE-1, WIRE-2
 5,000-track baseline (N-9)        ──► 5,500 baseline, 7,500 maximum, 750 per edge   SC-1, SC-2
 SIM flag on every simulated report──► operational vs training mode, never mixed     OP-1
 health messages (N-10)            ──► predictive models (FR-2.1, FR-2.2)            G-5, SP-3
```

## Blueprint changes (Google Doc master first)

The Product Owner pastes these into the Google Doc; the repo's `Architecture.MD` is mirrored only after that.

**1. Section 1, new bullet after "Central Aggregation & Command Core":**

> - **Operating Modes**: Every edge and core runs in exactly one mode, set by signed configuration and audited when changed. **Operational** mode processes live sensor feeds; any report marked simulated (ASTERIX SIM flag) is refused, counted and raised as a Caution, and never reaches a track. **Training** mode processes simulated feeds only; every track and console is marked TRAINING, and nothing from a training node enters the operational picture. A node never mixes the two.

**2. FR-1.1, before → after:**

> Before: Ingest radar tracks, ADS-B/IFF transponders, RF spectrum monitors, and environmental telemetry via deterministic low-latency message buses.
>
> After: Ingest radar tracks, ADS-B/IFF transponders, RF spectrum monitors, and environmental telemetry via deterministic low-latency message buses. **First live feeds: radar (ASTERIX CAT048) and ADS-B (ASTERIX CAT021) from sensors on the site network; each sensor is bound to its network source, and reports from any other source are refused and counted. IFF, RF and environmental feeds follow.**

**3. Section 3.4, before → after:**

> Before: … designed to support a baseline threshold of 5000 US standard concurrent tracks.
>
> After: … designed to support a baseline threshold of **5,500** US standard concurrent tracks **(the FAA's count of aircraft at peak operational times) and a maximum of 7,500 concurrent tracks system-wide, with up to 750 tracks per edge node and edge processing still within 50 ms per update.**

```text
 today's US peak (FAA)     5,500  =  new baseline
 maximum                   7,500  (~36% headroom)
 per edge                    750  →  10 edges carry 7,500; 8 carry today's peak
```

## Proposed stories (about 50 points)

| ID | Story | Blueprint | Points (Dev + Test) | Depends on |
|---|---|---|---|---|
| **OP-1** | **Operational and training modes:** mode from signed configuration, change audited; operational mode refuses SIM-flagged reports (counted, Caution); training mode marks every track and console TRAINING; the core refuses training tracks into the operational picture | §1 (new), FR-1.1 | 3 + 2 = **5** | N-1, N-4 |
| **LF-1** | **Live radar and ADS-B feeds:** ASTERIX over UDP from sensors on the site network; each sensor bound to its source address; unknown sources refused and counted; malformed datagrams refused, never guessed; built and tested with synthetic streams over real sockets | FR-1.1 | 5 + 3 = **8** | N-1 |
| **LF-2** | **Sensor feed health:** per-sensor rate, gaps and delay (report time vs edge clock); Caution when a feed is late or thin; shown on the console | FR-1.1, FR-4.2 | 2 + 1 = **3** | LF-1, C-3 |
| **WIRE-1** | **Production edge and core on the bus:** the shipped binaries (not harness stand-ins) send sealed tracks to the core over mTLS NATS and the core opens them (closes the open item from Sprints 5 and 6) | FR-1.3 | 5 + 3 = **8** | N-4, N-6 |
| **WIRE-2** | **Aerodrome bundles resent until each edge confirms** (open item from R-3: a push sent before an edge subscribes is otherwise missed) | FR-1.4 | 2 + 1 = **3** | R-3 |
| **SC-1** | **750 tracks per edge in parallel, 7,500 system-wide:** tracking split across cores so one edge holds 750 (with headroom measured beyond it) within 50 ms per update; capacity per edge measured and recorded | §3.4 | 5 + 3 = **8** | N-9 |
| **SC-2** | **Core intake at 7,500 tracks:** the core verifies and opens every edge's messages in parallel without falling behind; backlog and latency measured | §3.4, FR-1.3 | 3 + 2 = **5** | WIRE-1 |
| **G-5** | **Model card, explainability and lifecycle** for in-product ML (#56, carried slack). Must land before any FR-2.1 model is built | G-1 | 3 + 2 = **5** | — |
| **SP-3** | **Spike: predictive model approach** for FR-2.1 (trajectory, 30–300 s) and FR-2.2 (health forecasting): candidate methods, training data plan with synthetic data only, how it runs air-gapped, how G-5 applies | FR-2.1, FR-2.2 | 2 + 1 = **3** | G-5 |
| **Total** | | | **48** | |

**Not proposed for Sprint 7:** building the predictive models themselves. The refinement rule from #198 stands: G-5 first, then a spike, then model stories at Sprint 8 refinement.

## N-5 buffer size (Sprint 6) — decided

**Product Owner, 2026-11-27: 750 tracks per edge.** At one record per track every 5 s for 72 h that is about **46 GB per edge**. It is a setting, so a busy site can be given more. When full, the buffer keeps the newest (Product Owner, 2026-11-25).

## Open questions for the Product Owner

1. ~~Is 7,500 system-wide or per edge?~~ **Answered:** 7,500 system-wide, 750 per edge, 5,500 baseline.
2. **The test plan** (catalog TC-4.2-04, TC-S-02, TC-S-03, TC-S-05, TC-S-06, TC-S-08) says "5,000 tracks". With the new baseline, its master would say 5,500 for the baseline cases and 7,500 for the maximum. Shall I draft that change for the test plan's master?
3. **OP-1 schema:** marking a track TRAINING needs either a new field in the track message (a `telemetry.track.v3` and a blueprint 3.1 change) or a rule that training nodes never connect to an operational core at all. Which do you prefer?
4. **"Without the latency of legacy hardware integration":** is there a specific legacy interface or latency figure to meet? Without one, LF-1 keeps the existing 50 ms edge budget.

## Data boundary

Live feeds are built and tested only with synthetic data (G-2 R-3, G-4). Real sensor data never goes to an AI tool; the first run against real sensors is done by people on site.
