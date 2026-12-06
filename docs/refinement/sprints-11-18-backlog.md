# Backlog refinement — Sprints 11 to 18: emergencies, air-to-ground, hardening, sectorization, weather, Epic 8

**Status:** decisions by the Product Owner, Dec 6, 2026 (below). Stories created in **Backlog** as #483 – #538, each labelled with its program increment (PI-1, PI-2, PI-3); they move to Ready for Development one sprint ahead, as the two-sprint rule needs. Sprint dates follow the 2-week cadence after Sprint 10 and move if a sprint closes early.
**Why now:** the Product Owner supplied the NAD planning documents on Dec 6 and asked that the remaining gaps and the new modules be planned.
**Sources (PO documents, not in the repo):** Project Backlog Sprints 1–6 and Execution Tracker; Operational Overlay & Telemetry Scaling spec; Architecture & Operational Configuration V2 (§1–19); New Features, Epic 8; Air-to-Ground Communication, Epic 9 (NAD-901 … 912); Airspace Sectorization, Epic 11 (NAD-1101 … 1104); Weather Integration Module; Weather Integration Blueprint; Convective Weather Radar; CDR blueprint, Epic 10.

## Decisions (Product Owner, Dec 6, 2026)

| # | Question | Decision |
|---|---|---|
| 1 | AI ranking / scoring (Epic 8, CDR) | **Rule-based**, with plain-language rationale. No AI model in the runtime (`docs/ai-governance/policy.md`, G-4) |
| 2 | Counter-UAS scope | **Detection and tracking only** |
| 3 | Controlled / paid interfaces (Link 16, JTIDS, cross-domain guard, OPIR, space ADS-B, ED-137) | **Interface stubs only** |
| 4 | Hardware (detent switch, SDR radios, guard audio, EO/IR turret, GPU) | **Simulated in the harness** |
| 5 | IDs | Repo IDs, with NAD-xxx kept for traceability |
| 6 | Weather source | **Signed two-person offline import** (SP-5 Q8). No live internet link, DMZ poller or API keys. TC-WTH-01 and TC-WTH-06 are replaced by import-validation tests |
| 7 | Speech transcription (NAD-906) | **Offline only**, outside the operational system; transmissions searchable by time, frequency, track and squawk |
| 8 | Epic 10 CDR development plan (file arrived empty) | **PO re-exports it.** SEP-3, SEP-4 and DT-2 (18 pts) are held until then; CDR stories are added in a follow-up refinement |
| 9 | Program increments | **3 PIs of 3 sprints**, shown by label: PI-1 = S11–13, PI-2 = S14–16, PI-3 = S17–19 with S19 as the innovation and planning sprint |

## Merges (no duplicate stories)

```text
 Epic 9 NAD-902 squawk part ............ EM-1 (squawk detection)        guard-call part → A2G-2
 Epic 9 NAD-907 / 908 / 909 ............ EM-5 / EM-6 / EM-7 (Sprint 11, with the overlay emergencies)
 Epic 9 NAD-911 + Epic 8 NAD-813 ....... AAR-1 (one hash-chained replay)
 Epic 9 NAD-912 ........................ A2G-8 (key custody + null-safe CI gate), weather API keys dropped (decision 6)
 Convective radar EO/IR (TC-WX-EOIR-03)  EO-1 (published Beer-Lambert model; MODTRAN is licensed)
 Epic 11 NAD-1103 Link 16 part ......... behind IF-1 stub; SZ-3 keeps mTLS + training-track refusal
 Epic 10 CDR ........................... with SEP-3 / SEP-4 / DT-2 after the re-export
```

## Program increments

| PI | Sprints | Objective | Stories | Points |
|---|---|---|---|---|
| **PI-1** | 11 – 13 | Emergencies end to end, terminal operations, air-to-ground ingest and logging | 22 (+3 held for CDR) | 98 (+18) |
| **PI-2** | 14 – 16 | Network hardening, sectorization and hand-off, weather by signed import | 23 | 118 |
| **PI-3** | 17 – 19 | Epic 8 (counter-UAS detection, GNSS-denied, EO/IR, replay) and Epic 10 CDR once re-exported; S19 innovation and planning | 11 | 58 |

PI planning for the next increment happens in the last sprint of each PI. The held CDR stories (SEP-3, SEP-4, DT-2) are placed when the Epic 10 plan arrives.

## Roadmap

```text
 S11  Emergencies end to end: squawks, banner, positive ack, escalation, altitude bands, Tier 1/2, detent
 S12  Terminal operations + training scenarios        (+ CDR engine: held for Epic 10)
 S13  Air-to-ground ingest and logging (simulated guard audio), ED-137 stub
 S14  Network hardening, fuzz/DDoS, forensics, overlay router, key custody, Link 16 / CDG stubs
 S15  Sectorization: hand-off with detent, split/merge, inter-facility, custody context + rule-based threat scoring
 S16  Weather by signed import: schemas, profiles, wind-aware tracking, NEXRAD cells, advisories, weather gating
 S17  Epic 8: counter-UAS (detection/tracking), GNSS-denied fallback, EO/IR cueing
 S18  Epic 8: ghost tracks, covariance, after-action replay and scorecard, space stub, test gate
```


## PI-1 · Sprint 11 — 45 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **EM-1** (#484) | **Emergency squawk detection and persistence filter** | NAD-404, NAD-902 (squawk part) · Overlay spec 4.3 · FAA JO 7110.65 | 2 + 1 = **3** | — | Shawm / Srinivas |
| **EM-2** (#484) | **Squawk 7700: top-priority track rendering** | NAD-404 · Overlay spec 4.3 | 1 + 1 = **2** | EM-1 | Jerald / AshokK |
| **EM-3** (#485) | **Squawk 7600: lost-comms trajectory cone** | NAD-405 · Overlay spec 4.3 | 3 + 2 = **5** | EM-1 | Mohammed / Biju |
| **EM-4** (#486) | **Squawk 7500: covert verification and protective corridor** | NAD-406 · Overlay spec 4.3 · FAA JO 7110.65 | 3 + 2 = **5** | EM-1 | Ashok / Srinivas |
| **SEP-1** (#487) | **Altitude bands: 5,000 ft AGL floor, 10,000 ft transition, FL410 ceiling** | NAD-303 · Overlay spec 4.1 | 3 + 2 = **5** | — | Gorge / AshokK |
| **SEP-2** (#488) | **Tier 1 / Tier 2 predictive loss-of-separation alerts** | NAD-306 · Overlay spec 4.1 | 3 + 2 = **5** | SEP-1 | Jerald / Biju |
| **DT-1** (#489) | **Physical detent switch (simulated): no touch-only critical commands** | NAD-307 · Overlay spec 4.2 | 3 + 2 = **5** | — | Shawm / Srinivas |
| **EM-5** (#490) | **Emergency banner on the console (squawk and guard call)** | NAD-907 · Epic 9 F9.3 · Overlay spec 4.3 | 3 + 2 = **5** | EM-1 | Mohammed / AshokK |
| **EM-6** (#491) | **Mandatory positive acknowledgment with the detent switch** | NAD-908 · Epic 9 F9.3 | 3 + 2 = **5** | EM-5, DT-1 | Ashok / Biju |
| **EM-7** (#492) | **Unacknowledged alert escalation and supervisor override** | NAD-909 · Epic 9 F9.3 | 3 + 2 = **5** | EM-6 | Gorge / Srinivas |

## PI-1 · Sprint 12 — 38 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **TR-1** (#493) | **Emergency training scenarios, kept in training mode** | NAD-509 · ADR-013 operating modes | 2 + 1 = **3** | EM-1 | Shawm / Srinivas |
| **SEP-3** | **Dynamic vertical separation engine and high-speed buffers** _(held: Epic 10)_ | NAD-304 · Overlay spec 4.1 | 5 + 3 = **8** | SEP-1, SEP-2 | Jerald / AshokK |
| **SEP-4** | **Calibrated airspeed and energy-state deconfliction** _(held: Epic 10)_ | NAD-305 · Overlay spec 4.1 | 3 + 2 = **5** | SEP-3 | Mohammed / Biju |
| **DT-2** | **Tier 2 avoidance vector: human confirmation and manual override** _(held: Epic 10)_ | NAD-308 · Overlay spec 4.2 | 3 + 2 = **5** | DT-1, SEP-2 | Ashok / Srinivas |
| **TO-1** (#494) | **Landing-phase descent corridors below 5,000 ft AGL** | NAD-401 · Overlay spec 4.1 · NASR | 3 + 2 = **5** | — | Gorge / Biju |
| **TO-2** (#495) | **Approach spacing: longitudinal, wake turbulence and speed compression** | NAD-402 · FAA JO 7110.65 (public) | 3 + 2 = **5** | TO-1 | Shawm / Srinivas |
| **TO-3** (#496) | **Surface tracking and runway incursion alert** | NAD-403 · NASR | 3 + 2 = **5** | TO-1 | Mohammed / AshokK |
| **TO-4** (#497) | **Emergency tracks get priority in the terminal area** | NAD-410 · Overlay spec 4.3 | 1 + 1 = **2** | EM-1, TO-2 | Ashok / Biju |

## PI-1 · Sprint 13 — 33 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **A2G-1** (#498) | **Dual-guard audio ingest at the edge (simulated 121.5 / 243.0 MHz)** | NAD-901 · Epic 9 F9.1 | 5 + 3 = **8** | — | Shawm / Srinivas |
| **A2G-2** (#499) | **Guard transmission to track correlation** | NAD-902 · Epic 9 F9.1 | 3 + 2 = **5** | A2G-1, EM-1 | Jerald / AshokK |
| **A2G-3** (#500) | **Training audio never reaches an operational node** | NAD-903 · Epic 9 F9.1 · ADR-013 | 3 + 2 = **5** | A2G-1 | Mohammed / Biju |
| **A2G-4** (#501) | **Transmission log schema with signed capture (comm.transmission.v1)** | NAD-904 · Epic 9 F9.2 | 3 + 2 = **5** | A2G-1 | Ashok / AshokK |
| **A2G-5** (#538) | **72-hour edge buffer and core archive sync for transmissions** | NAD-905 · Epic 9 F9.2 · blueprint 4.4 | 3 + 2 = **5** | A2G-4 | Gorge / Biju |
| **A2G-6** (#502) | **Transmission search, with transcription offline only** | NAD-906 (rewritten) · Epic 9 F9.2 | 2 + 1 = **3** | A2G-4, A2G-5 | Jerald / Srinivas |
| **IF-4** (#503) | **ED-137 VoIP interface stub** | NAD-901 (ED-137 part) · Interface boundary only | 1 + 1 = **2** | — | Mohammed / Srinivas |

## PI-2 · Sprint 14 — 44 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **NH-1** (#504) | **Zones and micro-segmentation (sensor, edge, core, OOB, training)** | NAD-503 · Architecture 1 · A-10 containment | 3 + 2 = **5** | — | Shawm / Srinivas |
| **NH-2** (#505) | **Default-deny firewall and console port hardening** | NAD-504 · Architecture 1 | 3 + 2 = **5** | NH-1 | Jerald / AshokK |
| **NH-3** (#506) | **Ingest rate limiting and packet scrubbing** | NAD-505 · Overlay spec 5.2 | 3 + 2 = **5** | — | Mohammed / Biju |
| **NH-4** (#507) | **Fuzzing and DDoS stress gate** | NAD-508 · Overlay spec 5.2 gates 4–5 | 3 + 2 = **5** | NH-3 | Ashok / Srinivas |
| **NH-5** (#508) | **Forensic snapshot and P1 security dispatch** | NAD-510 · TC-4.4-06 | 2 + 1 = **3** | — | Gorge / AshokK |
| **OV-1** (#509) | **Simulation-to-operational overlay router** | NAD-704 · Overlay spec 3.1 · ADR-013 | 5 + 3 = **8** | — | Gorge / Biju |
| **HW-1** (#510) | **Console thermal and power telemetry (MIL-STD-810H)** | NAD-409 · system.health.v2 · E-6 | 1 + 1 = **2** | — | Shawm / AshokK |
| **IF-1** (#511) | **Link 16 / JTIDS interface stub** | NAD-407, NAD-411 · Interface boundary only | 2 + 1 = **3** | — | Jerald / Srinivas |
| **IF-2** (#512) | **Cross-domain guard interface stub** | NAD-408, NAD-809 · Interface boundary only | 2 + 1 = **3** | — | Mohammed / AshokK |
| **A2G-8** (#513) | **Key custody and null-safe schema gate** | NAD-912 (rewritten) · Epic 9 F9.4 · V2 §18.3 | 3 + 2 = **5** | A2G-4 | Ashok / Srinivas |

## PI-2 · Sprint 15 — 36 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **TS-1** (#514) | **Rule-based threat scoring and intent classification** | NAD-801 (rewritten) · Epic 8 F8.1 | 3 + 2 = **5** | EM-1, SEP-2 | Shawm / Srinivas |
| **TS-2** (#515) | **Score rationale on the console** | NAD-802 (rewritten) · Epic 8 F8.1 | 3 + 2 = **5** | TS-1, DT-1 | Jerald / AshokK |
| **SZ-1** (#516) | **Sector boundary hand-off with detent acceptance** | NAD-1101 · Epic 11 F11.1 · TC-1102 | 5 + 3 = **8** | DT-1 | Mohammed / Biju |
| **SZ-2** (#517) | **Sector split and merge under load** | NAD-1102 · Epic 11 F11.1 · TC-1101 | 5 + 3 = **8** | SZ-1, SEP-1, SC-1 | Ashok / Srinivas |
| **SZ-3** (#518) | **Inter-facility hand-off over mTLS, training tracks refused** | NAD-1103 (rewritten) · Epic 11 F11.2 · TC-1103 | 3 + 2 = **5** | SZ-1, IF-1, OV-1 | Gorge / AshokK |
| **SZ-4** (#519) | **Custody context kept through hand-off, islanding and re-homing** | NAD-1104 · Epic 11 F11.2 · TC-1104, TC-1105 | 3 + 2 = **5** | SZ-2, EM-6, RH-1 | Shawm / Biju |

## PI-2 · Sprint 16 — 38 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **WX-1** (#520) | **Weather schemas and signed offline import** | FR-1.4, V2 §18.1 · Weather Integration Module · SP-5 Q8 | 3 + 2 = **5** | FD-7 | Shawm / Srinivas |
| **WX-2** (#521) | **Vertical weather profile and ISA fallback** | Weather Integration Module · TC-WTH-05, TC-WTH-02 | 3 + 2 = **5** | WX-1 | Jerald / AshokK |
| **WX-3** (#522) | **Wind-aware tracking** | Weather Integration Module · TC-WTH-03, TC-WTH-07 | 3 + 2 = **5** | WX-2 | Mohammed / Biju |
| **WX-4** (#523) | **Convective cells from imported NEXRAD and storm hazard layer** | Convective Weather Radar · TEST-WX-01, TC-WTH-04 | 5 + 3 = **8** | WX-1, FD-6 | Ashok / Srinivas |
| **WX-5** (#524) | **SIGMET, G-AIRMET and PIREP advisories as 3D volumes** | Convective Weather Radar · TC-WX-ADVISORY-02 (parsing part) | 3 + 2 = **5** | WX-1 | Gorge / AshokK |
| **WX-6** (#525) | **Weather buffers and weather-blocked hand-offs** | Convective Weather Radar · TC-WX-INT-04 | 3 + 2 = **5** | WX-4, SZ-1, SEP-2 | Shawm / Biju |
| **A2G-7** (#526) | **Weather-coupled emergency advice and RF fade tagging** | NAD-910 (rewritten) · Epic 9 F9.4 | 3 + 2 = **5** | EM-3, A2G-1, WX-2 | Jerald / AshokK |

## PI-3 · Sprint 17 — 32 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **UAS-1** (#527) | **Low-altitude UAS detection: Remote ID and simulated micro-Doppler** | NAD-804 · Epic 8 F8.2 | 5 + 3 = **8** | — | Shawm / Srinivas |
| **UAS-2** (#528) | **Swarm clustering and incursion lookahead** | NAD-805 · Epic 8 F8.2 | 5 + 3 = **8** | UAS-1 | Jerald / AshokK |
| **UAS-3** (#529) | **UAS alert and hand-off record (detection and tracking only)** | NAD-806 (rewritten) · Epic 8 F8.2 | 2 + 1 = **3** | UAS-1 | Mohammed / Biju |
| **GN-1** (#530) | **GNSS-denied fallback to primary radar and dead reckoning** | NAD-808 · Epic 8 F8.3 | 5 + 3 = **8** | — | Ashok / Biju |
| **EO-1** (#531) | **EO/IR slew-to-cue (simulated turret)** | NAD-811, TC-WX-EOIR-03 · Epic 8 F8.4 | 3 + 2 = **5** | DT-1, WX-1 | Gorge / Srinivas |

## PI-3 · Sprint 18 — 26 pts

| ID | Story | Trace · tests | Dev + Test | Depends on | Dev / Test |
|---|---|---|---|---|---|
| **SPF-2** (#532) | **Ghost-track detection: ADS-B vs primary radar** | NAD-803 · Epic 8 F8.1 | 3 + 2 = **5** | GN-1 | Shawm / Srinivas |
| **CV-1** (#533) | **Track covariance and confidence across sources** | NAD-812 · Epic 8 F8.4 | 2 + 1 = **3** | GN-1 | Jerald / AshokK |
| **AAR-1** (#534) | **After-action replay from the audit and track logs** | NAD-813, NAD-911 · Epic 8 F8.5 | 5 + 3 = **8** | A2G-5, EM-6, WX-1 | Mohammed / Biju |
| **AAR-2** (#535) | **Rule-based debrief scorecard** | NAD-814 (rewritten) · Epic 8 F8.5 | 3 + 2 = **5** | AAR-1 | Ashok / AshokK |
| **IF-3** (#536) | **Space-based ADS-B and OPIR interface stub** | NAD-810 · Interface boundary only | 1 + 1 = **2** | — | Gorge / Srinivas |
| **QA-1** (#537) | **Epic 8 test harness and coverage gate** | NAD-815 · Epic 8 F8.5 | 2 + 1 = **3** | — | Gorge / Srinivas |

## Backlog health

59 stories, **292 pts** over 8 sprints (about 37 a sprint, under the 43.4 planning average, leaving room for the Epic 10 CDR stories). 56 stories (274 pts) created in Backlog now; 3 (18 pts) held for the CDR plan.

Every story carries the AI governance line (G-1 … G-6; synthetic data, public specifications only; no AI model in the runtime) and failure cases in its acceptance criteria.

## Not planned (out of scope under the decisions)

- Live weather polling, DMZ weather gateway, provider rate limiting and failover (decision 6).
- Speech recognition in the runtime (decision 7).
- MIL-STD-6016 J-series content, ED-137 content, MODTRAN (controlled or licensed).
- Any autonomous engagement or effector control (decision 2).
