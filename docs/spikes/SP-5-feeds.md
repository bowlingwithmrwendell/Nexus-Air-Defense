# SP-5 — IFF, RF spectrum and environmental feeds (FR-1.1)

**Story:** SP-5 (#385) · **Task:** #405 · **Sprint:** 8 · **Parent:** Feature 2 · **Dev:** Gorge · **Test:** Srinivas
**Status:** Recommendation for the refinement before the Sprint 8 midpoint (Dec 8) · **No code is built in this spike.**
**Rules applied:** public specifications and openly published datasets only; synthetic data only (G-2 R-3, G-4); every new dependency named (G-2 R-6); controlled material is named as controlled and designed around, never reproduced.

## Question

FR-1.1 says "IFF, RF and environmental feeds follow". For each of the three:

1. What formats and standards exist, who owns them, and can we get them for free?
2. Where does each fit: in the **track message** (`telemetry.track.v2`), the **health message** (`system.health.v2`), or a **new message type**?
3. What can be built from **public specifications only**, and what is controlled?
4. What synthetic data can we generate to test it?
5. Which stories, sized, go to the next refinement?

## Recommendation in one line each

| Feed | Recommended first input | Goes into | Built from public specs? |
|---|---|---|---|
| **IFF / SSR** (Modes 1, 2, 3/A, C, S) | More **CAT048** items from the radars we already read | **Track message**, as a new `iff` block (track schema v3) | **Yes.** ASTERIX is a free EUROCONTROL publication |
| **IFF Mode 4 / Mode 5** | Only the **result** the interrogator already puts in CAT048 (friend / no reply, authenticated yes / no) | Same `iff` block, summary flags only | **Result fields: yes. The waveform, crypto and keys: no, controlled.** NAD never interrogates and never holds a key |
| **Radar service messages** | **CAT034** (north marker, sensor status, jamming strobes) | **New `sensor.health.v1`** message (per sensor, not per node) | **Yes** |
| **RF spectrum** | **SigMF** recordings and an edge summary of band occupancy | **New `rf.spectrum.v1`** message. Raw samples never leave the edge | **SigMF and ITU-R SM.1809: yes. VITA 49.2: paid / members-only, defer** |
| **Environmental (weather)** | **CAT008** radar weather, then **METAR / TAF** by signed import | **New `env.weather.v1`** message | **Yes.** WMO, ICAO Annex 3 text forms and NWS data are public; GRIB2 deferred |

## How the feeds enter the edge and the core

```text
 SITE NETWORK (each source bound to its address, as N-1)               EDGE                                   CORE
 ─────────────────────────────────────────────────────                 ─────────────────────────────────      ─────────────────────────
 radar  ── CAT048 (+ IFF items, Mode 4/5 summary) ──┐
 ADS-B  ── CAT021 ──────────────────────────────────┼──► ingest ─► tracker (N-2) ─► telemetry.track.v3 ─────► nad.track.<edge> ─► picture, console
                                                    │                 (iff block: modes 1/2/3A/C/S,              (iff shown per track; classification
                                                    │                  Mode 4/5 result flags only)               is NOT set from IFF alone, Q2)
 radar  ── CAT034 service messages ─────────────────┴──► sensor health ─► sensor.health.v1 ─────────────────► nad.sensor.<edge> ─► alerts (C-3)
                                                          (rotation, NOGO, overload, jamming strobe)              Caution / Warning
 RF receiver ── SigMF files / (VITA 49.2 later) ───────► spectrum summary ─► rf.spectrum.v1 ──────────────────► nad.rf.<edge> ─► alerts, RF panel
                                                          (occupancy per band, interference events;
                                                           raw I/Q stays at the edge)
 radar  ── CAT008 weather vectors ──────────────────────► weather ─► env.weather.v1 ───────────────────────────► nad.env.<edge> ─► weather layer
 site weather station (METAR form) ─────────────────────┘
                                                                                     SIGNED IMPORT (two-person, as FR-1.4) ─► nad.env.core
 public weather (NWS / aviationweather.gov) ── downloaded OUTSIDE the air gap ── bundle ──┘   (never a live internet link: Q8)
```

All new subjects follow ADR-014: published by the edge on its own subject, opened at the core with the N-4 checks, refused as `EDGE_MISMATCH` otherwise. Each new sensor is bound to one network source (FR-1.1), and anything else is refused and counted.

## 1. Findings per feed

### 1.1 IFF and secondary surveillance radar (SSR)

| Item | Format and standard | Owner | Licence / availability | Update rate | Fits | Synthetic test data |
|---|---|---|---|---|---|---|
| **Mode 3/A code, Mode C altitude** | Already read from CAT048 (I048/070, I048/090). Add **I048/080** Mode 3/A confidence and **I048/100** Mode C code and confidence | EUROCONTROL (ASTERIX Part 4, CAT048, ed. 1.32, 2024-07-01) | Free PDF downloads from EUROCONTROL; open machine-readable definitions (`asterix-specs`) | One report per antenna scan | Track (`iff.mode3a`, `iff.mode_c_fl`) | Extend `crates/asterix` `scenario`: seeded codes, SIM flag set as today |
| **Mode 1, Mode 2 codes** (military, not encrypted) | CAT048 **I048/055** Mode-1 (FRN 23, 1 octet), **I048/050** Mode-2 (FRN 24, 2 octets), confidences I048/065, I048/060 | EUROCONTROL | Free | Per scan | Track (`iff.mode1`, `iff.mode2`) | Seeded octal codes |
| **Military flags** | CAT048 **I048/020** first extension: ME (military emergency), MI (military identification), FOE/FRI | EUROCONTROL | Free | Per scan | Track (`iff.military_emergency`, `iff.mode4`) | Flags set per scenario |
| **Mode S** address, capability, BDS registers | Address already read (I048/220). Capability **I048/230** (2 octets); BDS registers **I048/250** (8 octets per register). Mode S itself: **ICAO Annex 10 Vol IV** | ICAO (Annex 10); EUROCONTROL (ASTERIX) | Annex 10 is **sold** by ICAO; the ASTERIX items are free; the open textbook *The 1090 Megahertz Riddle* (TU Delft, CC BY-NC-SA 4.0) explains the messages | Per scan | Track (`iff.mode_s_address`, capability). BDS register contents not needed now | Addresses in the 0xF0xxxx test block, as today |
| **Mode 4** (legacy crypto IFF) | Result only: CAT048 I048/020 FOE/FRI, and the Reserved Expansion Field (FRN 28) item **M4E** (no Mode 4 / possibly / probably / friendly) | Waveform and crypto: US DoD / NATO, **controlled**. Result coding: EUROCONTROL, public | **Crypto controlled (COMSEC). Result fields public** | Per scan | Track (`iff.mode4`: result only) | Synthetic result values only |
| **Mode 5** (Mark XIIA, crypto IFF) | Result only: CAT048 RE items **MD5 / M5N** (summary: interrogated, authenticated ID reply, authenticated data reply), and CAT062 I062/110 at system level. Waveform: **STANAG 4193 / DoD AIMS 03-1000 series** | US DoD AIMS Program Office / NATO; **controlled** | **Controlled.** DSCA: Mode 5 standard documents are governed by US and NATO disclosure policies; keys come from the COMSEC authorities; only a test key via NSA | Per scan | Track (`iff.mode5`: summary flags only) | Synthetic SUM flags only. **PIN, national origin and mission code are never decoded or generated** (Q3) |
| **System tracks** (if a customer sends fused tracks) | CAT062 System Track Data, ed. 1.21 (2025-06-05) | EUROCONTROL | Free | Per update | Track (later) | Not needed now |
| **Older categories** | CAT001 (replaced by CAT048), CAT002 (replaced by CAT034) | EUROCONTROL | Free | — | **Not read.** Refused as today (unknown category) | — |

**What is controlled and how we design around it.** The Mode 4 and Mode 5 waveforms, cryptography, keying material and the AIMS 03-1000 / STANAG 4193 documents are controlled (COMSEC, US and NATO disclosure policy). This spike did not seek, read or reproduce them, and no story ever will. NAD **never interrogates** and **never holds a key**: the interrogator (customer equipment, with its own crypto unit) does that and reports its *result* inside ASTERIX, whose coding is public. NAD reads only the summary flags of that result. The fields whose *values* are operationally sensitive in a real deployment (Mode 5 PIN, national origin, mission code) are **stepped over by their known length, never decoded**, so a real feed cannot leak them into a track, a log or a prompt. Connecting a real Mode 4/5 interrogator is a customer accreditation activity, outside this backlog.

**Edition check (closes part of ADR-007 open item 1).** EUROCONTROL lists CAT048 ed. 1.32 (2024-07-01) as current; SP-2 verified ed. 1.31. The IFF story (FD-2) re-checks every item we read against 1.32 and confirms the I048/090 sign question (ADR-007 open item 2).

### 1.2 Radar service messages (sensor health)

| Item | Format and standard | Owner | Licence | Update rate | Fits | Synthetic test data |
|---|---|---|---|---|---|---|
| North marker, sector crossing | CAT034 ed. 1.29, I034/000 message types 1 and 2; **I034/041** antenna rotation period | EUROCONTROL | Free | Once per rotation (north), once per sector | **`sensor.health.v1`**: rotation period, "radar turning" | Encoder for CAT034 in `scenario`: north marker every simulated rotation |
| System configuration and status | **I034/050**: NOGO (not released for operational use), RDP and transmission overload, per PSR / SSR / Mode S channel | EUROCONTROL | Free | On change and periodically | `sensor.health.v1` → Caution (overload), Warning (NOGO) | Seeded faults: NOGO, overload |
| Processing mode, counters | I034/060 reduction steps; I034/070 message counts | EUROCONTROL | Free | Per scan | `sensor.health.v1` | Counts consistent with the CAT048 reports sent |
| **Jamming strobes** | I034/000 types 4 (jamming), 6 (SSR jamming), 7 (Mode S jamming), with the polar window I034/100 | EUROCONTROL | Free | On event | `sensor.health.v1` **and** an RF interference alert (links to 1.3) | Seeded strobe at a given azimuth |

**Why a new message and not `system.health`.** `system.health.v2` describes a *compute node* (CPU, memory, thermal, backhaul) and feeds the FR-2.2 predictor. A radar is a *sensor*, several per edge. Mixing them would change the predictor's inputs (SP-3, G-5 model card) and the failover rule (4.3). LF-2's feed health (late, thin) already lives per sensor; `sensor.health.v1` gives it, and CAT034, one message (Q4).

### 1.3 RF spectrum monitoring

| Format | Standard owner | Licence / availability | What it carries | Use in NAD | Synthetic test data |
|---|---|---|---|---|---|
| **SigMF** v1.x | SigMF project (GNU Radio community), GitHub | **Open, CC BY-SA 4.0** | Recording: `.sigmf-data` (raw samples) + `.sigmf-meta` (JSON: global, captures, annotations) | **Recommended first input:** recordings replayed as a feed, and the test fixture format | Python script writes seeded tones, noise and a "jammer" sweep at 1090 MHz / GNSS L1 into SigMF. No real capture used |
| **ITU-R SM.1809-0** (2007) | ITU-R | Free PDF from ITU (all rights reserved: read, don't copy text) | Line-based ASCII: header + one scan per line (time, level per frequency) | Second input: monitoring receivers that export scans | Seeded scan files |
| **ITU-R SM.2117-0** (2018) | ITU-R | Free PDF from ITU | Stored I/Q in **HDF5**, with frequency, sample rate, time, position | Later, if a customer's archive uses it; needs an HDF5 dependency (R-6) | — |
| **ANSI/VITA 49.2-2017 (R2024)** VRT | VITA | **Members-only store, $100 regular / $0 members.** Not free to us | Streaming signal data and context packets (frequency, gain, time) from RF devices | **Defer** until a real receiver is chosen. The adapter boundary is the summary message, so adding it later changes no other code | — |
| IEEE 1900.6-2011 | IEEE | Sold; **inactive-reserved since 2022** | Abstract sensing interfaces | **Not used** | — |

**Where it fits.** Raw I/Q is far too large for the backhaul and has no use at the core. The edge computes a **summary** and publishes **`rf.spectrum.v1`**: per monitored band, occupancy and noise floor over a window, plus **interference events** (band, start, end, peak level, bearing if known). Interference on 1030 / 1090 MHz (our own SSR and ADS-B) or GNSS L1 (1575.42 MHz, which degrades ADS-B positions, N-3) raises a Caution that names the sensors it may affect. Update rate: one summary per window (proposed 1 s) plus events as they happen.

**What it is not.** No direction finding, emitter identification or electronic-warfare library: those depend on threat data that is controlled. NAD reports *that a band is disturbed*, not *who* is transmitting.

### 1.4 Environmental feeds (weather)

| Format | Standard owner | Licence / availability | Update rate | Fits | Synthetic test data |
|---|---|---|---|---|---|
| **ASTERIX CAT008** ed. 1.3 (2021) monoradar-derived weather: polar / Cartesian vectors and contours, 3-bit intensity level | EUROCONTROL | Free | Per antenna scan, between start-of-picture and end-of-picture messages | **`env.weather.v1`** (precipitation areas by intensity) | CAT008 encoder in `scenario`: a seeded storm cell drifting across the sector |
| **METAR / SPECI, TAF** (text; WMO FM 15 / FM 51, ICAO Annex 3) and **IWXXM** (XML, release 2025-2) | WMO and ICAO | Text code forms and IWXXM schemas published by WMO; ICAO Annex 3 sold | METAR about hourly, SPECI on change; TAF several issues a day | `env.weather.v1` (station observation / forecast) | Generated METAR / TAF strings for fictitious station **`ZZZZ`** (ICAO's "no indicator"); no real station used |
| **NWS API** `api.weather.gov` (GeoJSON, JSON-LD, CAP) and **aviationweather.gov Data API** (raw, JSON, XML, IWXXM) | NOAA / NWS | Free, "free to use for any purpose"; User-Agent required; aviationweather.gov 100 requests a minute, 30 days held | Observations 7 days held; cache files every minute | **Outside the air gap only.** Brought in by signed import bundle (Q8) | Fixtures written by hand in the documented shape; no live download in tests |
| **GRIB2 / BUFR** (WMO FM 92 / FM 94, Manual on Codes WMO-No. 306 Vol I.2, 2025 edition), e.g. NOAA HRRR | WMO; NOAA for the model data | Code forms published by WMO; NOAA model data open | HRRR: every hour, 18 h ahead (48 h at 00/06/12/18 Z) | **Deferred** (Q9): winds aloft could improve FR-2.1, but decoding needs a large dependency (ecCodes) | — |

**"Environmental telemetry" has two meanings** (Q7). Weather that affects the air picture goes to `env.weather.v1`. Conditions *at the site* (shelter temperature, power) are node health and already partly in `system.health.v2` (`thermal_c`); they stay there.

**The air gap decides the input** (Q8). A live connection to NWS or aviationweather.gov is not possible on an air-gapped network. So weather enters from **on-site sources** (the radar's CAT008, a site weather station reporting in METAR form, bound like any sensor) and, for wider-area data, by the **signed two-person import** already built for FR-1.4 (R-2). Every weather item carries its observation time; data older than its limit is shown as stale with a Caution, never silently dropped or extrapolated.

## 2. What can be built from public specifications only

| Can be built now | Controlled or not free: designed around |
|---|---|
| CAT048 IFF items (Modes 1, 2, 3/A, C, S address and capability, military flags) | Mode 4 / Mode 5 waveform, crypto, keys, STANAG 4193 / AIMS 03-1000: **never sought or reproduced**; NAD reads only the interrogator's result |
| CAT048 RE Mode 4 / Mode 5 **summary flags** | Mode 5 PIN, national origin, mission code: **stepped over, never decoded** |
| CAT034 service messages, CAT008 weather | ICAO Annex 10 / Annex 3: sold; not needed because ASTERIX and WMO forms carry what we use |
| SigMF input and synthetic recordings; ITU-R SM.1809 scans | VITA 49.2: members-only purchase; **deferred** (Q5) |
| METAR / TAF text subset; NWS / aviationweather.gov documented JSON shape (fixtures only) | Any live weather feed into an AI tool: **never** (data boundary: live feeds are operational data) |
| | GRIB2 decoding: public, but needs ecCodes (Apache-2.0, large C library): **parked** (Q9) |

## 3. Proposed stories (for the refinement before Dec 8)

New **Sub-feature 2.6 — More sensor feeds (FR-1.1)** under Feature 2. Points are Dev + Test on the Fibonacci scale. Every story: synthetic data only, public specifications only, fail closed (unknown item → record refused, as ADR-007), every refusal counted per sensor. **AI governance:** G-1 … G-6 apply (G-2 R-3, R-5, R-6, G-4).

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **FD-1** | **Track schema v3 with an `iff` block:** modes 1, 2, 3/A, C, Mode S address, Mode 4 result, Mode 5 summary; each field null when not received, never filled in. Blueprint 3.1 changed in the Google Doc first | FR-1.1, 3.1 | 2 + 1 = **3** | **Q1** |
| **FD-2** | **IFF items from the radar:** read I048/050, /055, /060, /065, /080, /100, /230 and the I048/020 military bits; check every item we read against CAT048 ed. 1.32; settle the I048/090 sign (ADR-007 open items) | FR-1.1 | 3 + 2 = **5** | FD-1 |
| **FD-3** | **Mode 4 / Mode 5 result, summary only:** read RE items M4E and MD5/M5N SUM; step over PIN, national origin, mission code by length without decoding; IFF shown on the console track label | FR-1.1, FR-4.1 | 3 + 2 = **5** | FD-2 · **Q2, Q3** |
| **FD-4** | **Radar service messages (CAT034) → `sensor.health.v1`:** rotation period, NOGO, overload, jamming strobes; LF-2's late/thin moves into the same message | FR-1.1, FR-4.2 | 5 + 3 = **8** | LF-2 (done) · **Q4** |
| **FD-5** | **RF spectrum summary at the edge → `rf.spectrum.v1`:** SigMF input, occupancy per band, interference events on 1030/1090 MHz and GNSS L1, Caution naming affected sensors; raw samples never leave the edge | FR-1.1, FR-4.2 | 5 + 3 = **8** | FD-4 (jamming link) · **Q5, Q6** |
| **FD-6** | **Radar weather (CAT008) → `env.weather.v1`** and a console weather layer by intensity | FR-1.1, FR-4.1 | 5 + 3 = **8** | **Q7** |
| **FD-7** | **Station weather (METAR / TAF):** site weather station bound as a sensor, and wider-area METAR / TAF by signed import (FR-1.4 path); stale data flagged | FR-1.1, FR-1.4 | 3 + 2 = **5** | FD-6, R-2 (done) · **Q8** |
| | **Total** | | **42** | |

Parked, not proposed: GRIB2 model weather for FR-2.1 (Q9); VITA 49.2 input (Q5); CAT062 system tracks (no customer need yet).

```text
 FD-1 (schema v3) ──► FD-2 (IFF items) ──► FD-3 (Mode 4/5 summary, console label)
 FD-4 (CAT034 sensor health) ──► FD-5 (RF spectrum)
 FD-6 (CAT008 weather) ──► FD-7 (METAR / TAF)
```

### Acceptance criteria

**FD-1 Track schema v3**
- [ ] `schemas/telemetry.track.v3.json` adds an `iff` object; every field is null when not received; v2 kept for the record; `crates/schemas` and the harness read it (one source, `test_schema_source.py`)
- [ ] Blueprint 3.1 updated in the Google Doc first, then `Architecture.MD`
- [ ] Failure: a v3 message with an IFF field filled by a default (e.g. `0000` for "no code") fails validation; an unknown field in `iff` is refused
- [ ] Failure: a v2 message on a v3 subject is refused and counted, not upgraded silently

**FD-2 IFF items from the radar**
- [ ] Each new item decodes against hand-built byte vectors written from CAT048 ed. 1.32, independent of our encoder
- [ ] Every item already read is re-checked against ed. 1.32; differences recorded in ADR-007; I048/090 sign settled
- [ ] Failure: a wrong length, spare bit set, or code outside octal 0–7 refuses the record and its block, with a reason, counted per sensor
- [ ] Failure: garbled or not-validated codes (confidence / V / G bits) are carried as not valid, never shown as valid
- [ ] Planted bugs caught: wrong Mode 2 length; validated bit ignored; Mode 1 read as Mode 2

**FD-3 Mode 4 / Mode 5 result, summary only**
- [ ] M4E and MD5/M5N summary flags reach the track's `iff` block and the console label (e.g. "M5 auth")
- [ ] PIN, national origin and mission code are stepped over by their specified length and **never decoded, stored, logged or displayed** (test: a synthetic value planted there never appears in any output)
- [ ] IFF never changes `classification` by itself (per Q2)
- [ ] Failure: an RE field whose declared length does not match its contents refuses the record; an unknown RE item refuses the record
- [ ] Failure: Mode 5 "interrogated, no reply" is shown as such, never as "friendly" and never blank

**FD-4 Radar service messages → `sensor.health.v1`**
- [ ] `schemas/sensor.health.v1.json` (blueprint first): sensor id, rotation period, release status, overloads, jamming strobes, LF-2 rate/delay
- [ ] No north marker for 2 rotations → Caution "radar not turning or not reporting"; NOGO → Warning; overload → Caution; each clears when it recovers, logged
- [ ] Jamming strobe → Caution naming the sensor and azimuth sector
- [ ] Failure: CAT034 from an unbound source refused and counted; SIM-flagged service messages refused in operational mode (OP-1)
- [ ] Failure: rotation period outside the configured range raises a Caution, never accepted as normal

**FD-5 RF spectrum summary → `rf.spectrum.v1`**
- [ ] Edge reads SigMF recordings (replayed at real time) for configured bands; publishes one summary per window and each interference event
- [ ] Interference on 1030/1090 MHz or GNSS L1 above threshold → Caution naming the sensors it may affect (radar SSR, ADS-B); clears with "restored", logged
- [ ] Raw samples never leave the edge (test: nothing on any bus subject is larger than the summary limit)
- [ ] Failure: a SigMF file with missing or contradictory metadata (no sample rate, unknown datatype, centre frequency outside the band) is refused, never guessed; the receiver going silent raises "RF monitor not reporting"
- [ ] Synthetic recordings only, generated from a seed by a script in the repo

**FD-6 Radar weather → `env.weather.v1`**
- [ ] CAT008 polar and Cartesian vectors and contours decode against hand-built vectors from ed. 1.3; a weather picture is accepted only between start-of-picture and end-of-picture, with the item count matching I008/120
- [ ] Console weather layer by intensity level, declutterable (C-4), never hiding tracks
- [ ] Failure: a picture whose count does not match, or with no end-of-picture, is discarded whole, the last good picture shown with its age; older than 2 scans → stale, Caution

**FD-7 Station weather**
- [ ] A site weather station is bound to one source like a sensor; METAR / TAF text parsed for wind, visibility, ceiling, temperature, pressure
- [ ] Wider-area METAR / TAF arrives only by signed two-person import (R-2 path); unsigned, altered or older bundles refused
- [ ] Failure: a report that does not parse is refused with a reason, never partly used; a METAR older than its limit (proposed 75 min) shown stale with a Caution
- [ ] Fixtures for fictitious station `ZZZZ` only

## 4. Questions for the Product Owner

Each question gives a recommendation. "Approve as recommended" answers them all.

| # | Question | Recommendation |
|---|---|---|
| **Q1** | Add an `iff` block to the track message (schema v3), or keep only `iff_squawk`? | **Add the block (v3).** One squawk field cannot hold Modes 1, 2, C, S and the Mode 4/5 result. Change the blueprint 3.1 in the Google Doc first |
| **Q2** | May an IFF result change a track's classification automatically? | **No, not in this phase.** IFF is shown as evidence on the track label. No reply never makes a track HOSTILE; an authenticated Mode 5 reply never makes it FRIENDLY by itself. Classification rules are a later, separate decision |
| **Q3** | Mode 4 / Mode 5: what does NAD handle? | **The interrogator's summary result only.** NAD never interrogates, never holds keys, never decodes PIN, national origin or mission code. Connecting a real Mode 4/5 interrogator is a customer accreditation item, outside this backlog |
| **Q4** | Radar status (CAT034): a new `sensor.health.v1` message, or extend `system.health`? | **New `sensor.health.v1`**, per sensor. `system.health` stays per node, so the FR-2.2 predictor and the failover rule are unchanged |
| **Q5** | RF input format first: SigMF (open) or VITA 49.2 (members-only, $100 to non-members)? | **SigMF first** (free, open licence, fits the strict budget). VITA 49.2 when a real receiver is chosen; the summary message keeps the rest of the code unchanged |
| **Q6** | Which RF bands are monitored first? | **1030 MHz and 1090 MHz** (our own SSR and ADS-B) and **GNSS L1, 1575.42 MHz** (positions in ADS-B). Others by configuration later |
| **Q7** | What does "environmental telemetry" in FR-1.1 mean? | **Weather that affects the air picture** (precipitation, wind, visibility, ceiling). Site conditions (shelter temperature, power) stay node health. Reword FR-1.1 in the Google Doc to say so |
| **Q8** | How does weather from outside reach an air-gapped system? | **On-site sources live** (radar CAT008, site weather station), **outside data only by signed two-person import** as FR-1.4. Never a live internet connection |
| **Q9** | GRIB2 model weather (winds aloft for trajectory prediction)? | **Park it.** It needs the ecCodes library (R-6 review) and large files; revisit only if FR-2.1 measures short with wind as the cause (SP-3) |

## 5. Backlog health if approved

| | Points |
|---|---|
| FD-1 … FD-7 (Sub-feature 2.6) | 42 |

About one sprint at the planning average (43.4). It can be split: **IFF** (FD-1, FD-2, FD-3: 13) and **sensor health** (FD-4: 8) first, as they make the existing feeds richer; **RF** (FD-5: 8) and **weather** (FD-6, FD-7: 13) after.

## Sources

Public sources only, read on 2026-12-03. No controlled document was sought or read.

**ASTERIX (EUROCONTROL)**
- [ASTERIX categories and statuses (2025-10-22)](https://www.eurocontrol.int/sites/default/files/2025-10/categories-and-statuses-2025-10-22.pdf): CAT001 → CAT048, CAT002 → CAT034, CAT008 ed. 1.3, CAT034 ed. 1.29, CAT048 ed. 1.32, CAT062 ed. 1.21, CAT021 ed. 2.7
- [CAT048 publication page](https://www.eurocontrol.int/publication/cat048-eurocontrol-specification-surveillance-data-exchange-asterix-part-4-category-48) and [CAT008 publication page](https://www.eurocontrol.int/publication/cat008-eurocontrol-specification-surveillance-data-exchange-asterix-part-3-category-008) (free PDF downloads)
- Open machine-readable definitions (`asterix-specs`): [CAT048 ed. 1.31](https://zoranbosnjak.github.io/asterix-specs/specs/cat048/cats/cat1.31/definition.pdf) (FRNs and lengths of I048/050, /055, /060, /065, /080, /100, /230, /250, RE), [CAT048 Reserved Expansion Field ref. 1.13](https://zoranbosnjak.github.io/asterix-specs/specs/cat048/refs/ref1.13/definition.html) (MD5, M5N, M4E), [CAT034 ed. 1.29](https://zoranbosnjak.github.io/asterix-specs/specs/cat034/cats/cat1.29/definition.html), [CAT008 ed. 1.3](https://zoranbosnjak.github.io/asterix-specs/specs/cat008/cats/cat1.3/definition.html), [CAT062 ed. 1.17](https://zoranbosnjak.github.io/asterix-specs/specs/cat062/cats/cat1.17/definition.html) (I062/110)

**IFF and Mode S**
- [DSCA policy memo 11-40 on Mode 4 / Mode 5 IFF release](https://samm.dsca.mil/node/1222) (superseded by DSCA 18-14): Mode 5 documents under US and NATO disclosure policy; keys from COMSEC authorities; AIMS 03-1000 certification
- [ICAO Annex 10 Vol IV (ICAO store)](https://store.icao.int/en/annex-10-aeronautical-telecommunications-volume-iv-surveillance-radar-and-collision-avoidance-systems): Mode A/C/S, sold
- [Junzi Sun, *The 1090 Megahertz Riddle* (TU Delft, 2021, CC BY-NC-SA 4.0)](https://books.open.tudelft.nl/home/catalog/book/11)

**RF spectrum**
- [SigMF specification (GitHub)](https://github.com/sigmf/SigMF), CC BY-SA 4.0
- [ITU-R SM.1809-0](https://www.itu.int/rec/R-REC-SM.1809/en) ([PDF](https://itu.int/dms_pubrec/itu-r/rec/sm/R-REC-SM.1809-0-200704-I!!PDF-E.pdf)) and [ITU-R SM.2117-0](https://www.itu.int/rec/R-REC-SM.2117/en) ([PDF](https://www.itu.int/dms_pubrec/itu-r/rec/sm/R-REC-SM.2117-0-201809-I!!PDF-E.pdf))
- [ANSI/VITA 49.2-2017 (R2024) in the VITA store](https://www.vita.com/Sys/Store/Products/258944): members-only, $100 regular
- [IEEE 1900.6-2011](https://standards.ieee.org/ieee/1900.6/4480/): inactive-reserved since 2022

**Weather**
- [WMO Manual on Codes Vol I.2 (GRIB, BUFR)](https://community.wmo.int/volume-i2) and [WMO IWXXM](https://community.wmo.int/iwxxm)
- [NWS API documentation](https://www.weather.gov/documentation/services-web-API) and [aviationweather.gov Data API](https://aviationweather.gov/data/api/)
- [NOAA HRRR on AWS Open Data](https://docs.opendata.aws/noaa-hrrr-pds/readme.html) and [Herbie HRRR notes](https://herbie.readthedocs.io/en/stable/user_guide/background/model-info/hrrr.html) (hourly cycles, 18 h / 48 h)
