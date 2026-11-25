# ADR-007 — Sensor input: ASTERIX CAT048 and CAT021

**Spike:** SP-2 (#202, tasks #217, #218) · **Status:** PROPOSED — Product Owner chose ASTERIX on 2026-11-25 (refinement #198); this ADR records how · **Date:** 2026-11-25
**Blueprint:** FR-1.1 · **Rules applied:** free tools only · fail closed · no real sensor data (G-2 R-3) · every new dependency checked (G-2 R-6)

## Decision

The edge reads radar and ADS-B in **ASTERIX**, the EUROCONTROL standard for surveillance data, through a small decoder of our own (`crates/asterix`, no dependencies).

| Category | Source | Edition read | Specification |
|---|---|---|---|
| **CAT048** | Monoradar target reports (radar) | **1.31** (2022-10-03) | EUROCONTROL-SPEC-0149-4 |
| **CAT021** | ADS-B target reports | **2.7** (2025-07-02) | EUROCONTROL-SPEC-0149-12 |

## Items read

| Category | FRN | Item | What the edge uses it for |
|---|---|---|---|
| 048 | 1 | I048/010 Data source | Which radar |
| 048 | 2 | I048/140 Time of day | Report time (LSB 1/128 s) |
| 048 | 3 | I048/020 Target report descriptor | Detection type; **SIM** (simulated) flag |
| 048 | 4 | I048/040 Measured position (polar) | Range (LSB 1/256 NM), azimuth (LSB 360/2¹⁶ °) |
| 048 | 5 | I048/070 Mode-3/A code | Squawk |
| 048 | 6 | I048/090 Flight level | Altitude (LSB 1/4 FL) |
| 048 | 8 | I048/220 Aircraft address | Joins radar to ADS-B |
| 048 | 9 | I048/240 Aircraft identification | Callsign |
| 048 | 11 | I048/161 Track number | Radar's own track number |
| 048 | 13 | I048/200 Calculated track velocity | Ground speed, heading |
| 021 | 1 | I021/010 Data source | Which ground station |
| 021 | 2 | I021/040 Target report descriptor | Address type; **SIM** flag |
| 021 | 3 | I021/161 Track number | |
| 021 | 5 / 12 | I021/071 / I021/073 Time | Applicability, else reception (LSB 1/128 s) |
| 021 | 6 / 7 | I021/130 / I021/131 Position WGS-84 | LSB 180/2²³ ° or 180/2³⁰ ° (high resolution preferred) |
| 021 | 11 | I021/080 Target address | Joins ADS-B to radar |
| 021 | 17 | I021/090 Quality indicators | NUCp/NIC (position integrity), for N-3 |
| 021 | 21 | I021/145 Flight level | Altitude (LSB 1/4 FL, signed) |
| 021 | 23 | I021/200 Target status | Military emergency, surveillance status |
| 021 | 26 | I021/160 Airborne ground vector | Ground speed, track angle |
| 021 | 29 | I021/170 Target identification | Callsign |

## Fail closed: what is refused

An ASTERIX record says **which** items follow (the FSPEC) but not **how long** they are. To step over an item the decoder must know its exact length. So:

```text
 record FSPEC names only items in the table above   ──►  decoded
 record FSPEC names any other item                   ──►  REFUSED "item the edge does not read"
 block length ≠ bytes received · record cut short     ──►  REFUSED
 unknown category · spare bit set · value out of range ──►  REFUSED
 one bad record in a block                            ──►  the WHOLE block REFUSED (no half-read blocks)
```

Nothing is guessed. Each refusal carries a reason so N-1 can count refusals per sensor and report them. A real radar that sends more items than this table (for example I048/130 plot characteristics) is refused until those items are added, with their lengths checked against the specification.

## Why our own decoder (G-2 R-6)

| Option | Finding | Verdict |
|---|---|---|
| `asterix` crate (MIT) | CAT048 and CAT034 only, **no CAT021**; little maintenance activity | No: half the input missing |
| Generate from the open `asterix-specs` definitions | Complete, but adds a code generator and its licence to check | Later, if the item list grows a lot |
| **Own decoder for the items above** | About 900 lines with docs, no dependencies, every length and scale checked against the specification | **Yes** |

The specifications are public EUROCONTROL documents. The code is our own, written from them (G-2 R-5).

## Synthetic data only (G-2 R-3)

`scenario::Scenario` generates traffic from a seed: same seed, same bytes. Every report has the **SIM** flag set, and every aircraft address is in the 0xF0xxxx test block. There is no real sensor data anywhere.

## Tests (SP-2)

| Test | What it proves |
|---|---|
| Hand-built byte vectors (CAT048, CAT021, callsign, negative FL) | Decoding matches the specification, independent of our encoder |
| Round trips within one LSB | The simulator's encoder and the decoder agree |
| Refusals (11 cases) | Every refusal rule above |
| Scenario | Same seed, same bytes; every block decodes, is marked simulated, fits a 1,400-byte packet; radar and ADS-B agree on each aircraft's position |
| Planted bugs: 7 of 7 caught | Unsigned positions, unsupported items skipped, wrong range LSB, flight level sign, bad record skipped, SIM not set |

## Open items (before N-1 reads a real feed)

1. **CAT048 edition 1.32** (2024-07-01) is the latest. This spike verified edition 1.31; check the items above against 1.32 before any real radar is connected.
2. **I048/090 flight level sign:** decoded as 14-bit two's complement. Confirm against the EUROCONTROL PDF (the structured summary used for this spike did not state the sign).

## Product Owner review

- [ ] Editions and items as listed
- [ ] Fail-closed rule: unknown items refuse the record; a bad record refuses its block
- [ ] Own decoder, no new dependency
