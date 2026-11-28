# ADR-005 — US aerodrome reference data

**Spike:** SP-1 (#93, task #116) · **Status:** ACCEPTED — 2026-11-24, Product Owner · **Date:** 2026-11-23
**Depends on:** ADR-002 (NATS), E-2 (key store), A-6 (signed lists, refuse older) · **Rules applied:** free tools and data only · air-gapped · strict access by default · checked against FAA sources (G-2 R-1)

## Why this exists

Found as a blueprint gap on 2026-11-22: the blueprint never mentions airports or airfields, yet airspace surveillance needs them. A track "2 NM east of KDFW, descending" means something different from the same track in open country.

## 1. Where is it used?

| Use | Requirement | Runs at | Why it needs aerodromes |
|---|---|---|---|
| Incursion vectors (protected zones) | FR-2.1 | **Edge** and core | "Flag airspace incursion vectors" needs zones to flag against: airfields and their Class B/C/D airspace |
| Console map layer and labels | FR-4.1 | Console (served by its edge or core) | Labels such as "near KDFW"; airfield symbols on the tactical display |
| "Data out of date" alert | FR-4.2 | Console | A Caution when the 28-day cycle has expired (see 5) |
| Track context (candidate) | FR-1.2 / FR-2.1 | Edge | Traffic climbing out of or descending into a known field is expected; the same profile elsewhere is not. **Not decided**: a candidate for the FR-2.1 stories |

**So all three tiers need it, and the edge must hold its own copy.** FR-2.1 runs at the edge, and an edge can be cut off for 72 hours (Architecture 4.1). Seeing never stops, so the edge keeps its last good copy while isolated.

## 2. Which identifiers?

| Identifier | Role | Example: Dallas/Fort Worth International | Notes |
|---|---|---|---|
| **FAA location identifier (LID)** | **Primary key** | `DFW` | Every US facility in the FAA register has one, including heliports and small fields |
| **ICAO code** | Second key | `KDFW` | Many small fields and heliports have none |
| IATA code | **Display label only** | `DFW` | Only for fields with airline service; never used as a key |

**Why the LID is the key, not ICAO:** it is the only code every US facility has. ICAO is kept for systems and messages that use it. IATA is never a key, because many fields have no IATA code and the official IATA list is a paid licence (budget rule).

## 3. Which source?

| Source | Cost / licence | Has | Verdict |
|---|---|---|---|
| **FAA NASR 28-day subscription** | Free; the FAA states all its digital products are public domain | Airports and other landing facilities (APT), class airspace (CSV and ESRI shapefiles), on a 28-day cycle, posted 28 days before the effective date; coordinates in NAD 83 | **Use: the authority for US data** |
| OurAirports | Free; public domain, "no guarantee of accuracy" | Worldwide, includes IATA codes, updated daily | **Only for the IATA display label,** never for position or safety logic |
| IATA code list | Paid licence | Official IATA codes | **No** (budget rule) |

**Military airfields.** The FAA register records ownership, including military codes such as Air Force (MA) and Navy (MN), so military fields registered with the FAA come in through NASR. **Fields not registered with the FAA would need a military source. Product Owner question 3 below.**

## 4. What fields?

| Phase | Fields | NASR file |
|---|---|---|
| **1 (register)** | LID, ICAO, IATA label, name, facility type (airport, heliport, seaplane base…), civil or military ownership, reference-point latitude and longitude (NAD 83), elevation | APT (base file) |
| **2 (zones)** | Class B, C, D airspace polygons with floor and ceiling | Class Airspace (shapefiles / CLS_ARSP) |
| Later, if FR-2.1 needs it | Runway ends and headings (approach and departure corridors) | APT (runway files) |

## 5. How does it reach the air-gapped network?

```text
 INTERNET SIDE (outside)                      AIR-GAPPED CORE                        EDGES
 1. download NASR cycle from faa.gov          4. import: check signature (key store),
 2. record SHA-256, build bundle                 cycle newer than held, dates valid    6. pushed on the security
    {cycle, effective, expires, records}      5. two-person import, audit-logged          link, same checks as A-6
 3. sign bundle offline with the import key   ─────────────────────────────────────►  keep last good copy
    ═══ removable media, checked in ═══►         refuse unsigned / altered / older        while isolated
```

- **The FAA does not sign NASR files.** Our trust starts at download: the files come from faa.gov over HTTPS, their SHA-256 is recorded, and the bundle is signed with **our import key** (key store, E-2) before it crosses the air gap.
- **The core refuses** an unsigned, altered, older-cycle (rollback) or wrongly dated bundle, and logs every refusal in `security.audit.v1`. This is the same pattern as A-6 revocation lists, so it reuses that code and its tests.
- **Who may import:** a person with a data-officer role, plus a supervisor co-sign (two-person rule, as in DD-01). **Product Owner question 2.**
- **When a cycle expires** without a new import, the old data **stays in use** (seeing never stops) and every console shows a Caution, "Aeronautical data out of date — cycle 2026-11-26 expired". Each new cycle is posted 28 days before it takes effect, so a late import means someone missed four weeks of notice.

## 6. Does a schema change?

**`telemetry.track.v1` does not change.** It allows no extra fields, and "nearest aerodrome" can be worked out from the track's position whenever it is needed, so there is nothing to store on every track message.

**A new schema is needed for the bundle:** `aero.reference.v1` (cycle, effective and expiry dates, records). It goes in `schemas/` beside the other three, the only copy, as today.

## 7. How big is the build? (proposed stories)

| # | Story | Points |
|---|---|---|
| R-1 | Aerodrome register: read the NASR APT CSV into `aero.reference.v1` (LID, ICAO, name, type, ownership, position, elevation); malformed or duplicate rows reported, never silently dropped | 5 |
| R-2 | Signed import at the core: verify the signature, refuse unsigned, altered, older or wrongly dated bundles, two-person import, every decision audited | 5 |
| R-3 | Push to edges on the security link; edge keeps its last good copy while isolated; Caution when the cycle expires | 3 |
| R-4 | Class B/C/D airspace polygons into the bundle (phase 2) | 5 |
| R-5 | IATA display labels from OurAirports, marked "display only" | 2 |
| R-6 | Console airfield layer and "near KDFW" labels | 3 (with the Feature 4 console stories) |
| | **Total** | **23** |

Use in FR-2.1 incursion detection is sized with the FR-2.1 stories, which do not exist yet.

## Draft blueprint wording (updated by this spike)

> **FR-1.4 Aeronautical Reference Data**: Maintain an air-gapped register of every US aerodrome in the FAA NASR publication, keyed by FAA location identifier, with ICAO code as a second key and IATA code kept as a display label only. Load it through a signed, two-person import each 28-day cycle; the core and every edge refuse any unsigned, altered or older bundle. Each edge keeps its last good copy while isolated. When the current cycle expires without a new import, the last data stays in use and consoles raise a Caution "Aeronautical data out of date". Used by FR-2.1 (protected zones) and FR-4.1 (map layer and labels).

## Product Owner review

- [x] **1. Answers approved** as written: FAA LID as key, ICAO second, IATA display only; FAA NASR as source; edge keeps its own copy; `telemetry.track.v1` unchanged
- [x] **2. Import rule:** data officer + supervisor co-sign (two-person import)
- [x] **3. Military fields not in NASR:** out of scope for now
- [x] **4. Blueprint wording:** FR-1.4 approved as drafted above. **Wendell adds it to the Google Doc master first**, then it goes into `Architecture.MD`
- [x] **5. Stories R-1 to R-6:** create in the backlog as sized (23 pts)

> **Record note (2026-11-24):** this ADR merged on 2026-11-23 (#122) before review. The Product Owner decided on 2026-11-24 by accepting the recommended defaults.

## R-5 as built (2026-11-28, #132)

How the IATA display label is joined (`crates/aero-reference/src/iata.rs`, `nasr-bundle --iata`):

| Case | What happens |
|---|---|
| One OurAirports row matches the field by ICAO, or by LID in the same country | `iata_label` = its IATA code |
| The matching rows give different codes | No label; reported as a conflict, with the OurAirports lines |
| One code would label two fields | Neither gets it; reported |
| A code that is not 3 letters or digits | Ignored; reported |
| A US code that matches no field | Reported (US only: NASR lists only some fields abroad, so foreign codes would be noise) |

A label problem never holds back the register. Only the label is left off, and every case is listed for a person to check before signing (R-2).

The bundle records where the labels came from in `labels_source`, with `"use": "DISPLAY_ONLY"`. Each record carries `iata_label`, which is null when there is none.

The key stays the FAA LID. A test confirms that no code outside the register builder reads the label.

Measured against the 2026-10-01 cycle:
- 2,158 of 19,427 fields labelled
- 0 conflicts
- 20 US codes matched no field (closed or unlisted strips and seaplane bases)

## R-6 as built (2026-11-28, #133)

The console map layer and the "near" label (`services/edge/src/airfields.rs`, `console/src/app.ts`):

| | Rule | Why |
|---|---|---|
| On the layer | Operational **airports**, **public or military**, within **60 NM** of the site (the scope's range) | Private strips and heliports would bury the scope: the register holds 426 fields of every kind within 60 NM of the harness site near DFW; 34 pass this rule |
| Symbol and label | A ringed cross. It is labelled with the ICAO code (or the FAA LID if there is none), plus the IATA code when it differs. Example: `KDFW DFW`, `0F2` | ICAO and LID are the keys (§2); the IATA code is shown, never used to find a field |
| "near" label | `near KDFW`: the nearest layer field within **10 NM** of the track, worked out by the edge from the track's position at every picture | Display only: `telemetry.track.v2` is unchanged (tested) |
| A new cycle | The layer is worked out again from the new held bundle | A closed field leaves the scope (tested) |

The 60 NM and 10 NM limits and the public-or-military rule are open to the Product Owner's review, and are constants in `airfields.rs`.

## R-4 as built (2026-11-28, #131)

Class B, C and D airspace goes into the same `aero.reference.v1` bundle (`crates/aero-reference/src/airspace.rs`; `nasr-bundle --airspace <Class_Airspace.shp> <CLS_ARSP.csv>`):

| | Rule | Why |
|---|---|---|
| Source | The NASR class airspace shapefile (`Additional_Data/Shape_Files/Class_Airspace`, NAD83), one polygon and one attribute row per record. Public domain | The FAA's own geometry for every class airspace volume; FAA files, so the §3 licence holds |
| Which records | Class **B, C and D**; Class E is counted and not carried | The story's scope. In the 2026-10-29 file: 369 B, 340 C, 578 D, 4,334 E |
| Its cycle | The shapefile has no date. The cycle comes from `CLS_ARSP.csv` of the same release, and must equal the register's or **no bundle** is built | A boundary from one cycle next to fields from another is wrong data, so the build stops instead (tested) |
| Bad records | Each one is named by record number, and **no bundle** is built while any is open (as R-1). The checks: a ring not closed, fewer than 4 points, a point off the globe, no area, only holes, a null shape; a floor not below the ceiling; an unknown unit, code or limit wording; a deleted row; and `LOCAL_TYPE` disagreeing with `CLASS` (a second column for the same fact, which catches a shifted row) | The story: "never silently dropped". Records read = kept + other classes + problems (tested) |
| Limits | Floor and ceiling in whole feet, each with `SFC` or `MSL` and whether the altitude itself is inside. Example: Arlington's Class D ceiling is "up to but not including 2,000 ft MSL" (`TNI`) | So an incursion check (FR-2.1) can apply the exact edge |
| No airport identifier | 3 records in this file (Lynden ×2, Sault Ste Marie). Each is kept with a null ident and listed for a person | A missing label is not a missing boundary |
| Cross-check | Fields that `CLS_ARSP.csv` flags with no polygon filed under them, and polygons under fields it does not flag, are listed and never block. Example: **DAL** is under the Dallas Class B, which the FAA files under DFW | 23 in this file, nearly all shared Class B areas or fields outside the US |
| Points | Each ring is simplified so that **every published vertex lies within 1 m** of the stored ring (Douglas-Peucker: vertices are dropped, never moved). Coordinates are stored to 7 decimals (1.1 cm). 4,151,664 points become 319,557, and the bundle is 14 MB | The FAA draws arcs with a vertex about every 18 m. At full detail the bundle would be over 100 MB for no change at the scale of a radar fix. Every vertex is checked against the bound in the real-data test |
| Bundle file | Compact JSON (no indentation) | Indenting every point made the file four times larger. A person checks the summary `nasr-bundle` prints, not the file |
| Import | The core and every edge check the airspace part as closely as the records before holding anything: ids sorted and unique, B/C/D only, whole-foot limits, closed rings on the globe, an outer ring, counts that agree. If anything fails, the whole bundle is refused and audited (R-2, R-3) | The same signing and import rules as R-2 (tested with the key store and at the real edge) |

The 1 m tolerance is open to the Product Owner's review, and is the constant `SIMPLIFY_TOLERANCE_M`. Setting it to 0 keeps every vertex.
