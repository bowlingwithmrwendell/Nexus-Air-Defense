# ADR-007 — Sensor input: ASTERIX CAT048 and CAT021

**Spike:** SP-2 (#202, tasks #217, #218) · **Status:** PROPOSED — Product Owner chose ASTERIX on 2026-11-25 (refinement #198); this ADR records how · **Date:** 2026-11-25
**Blueprint:** FR-1.1 · **Rules applied:** free tools only · fail closed · no real sensor data (G-2 R-3) · every new dependency checked (G-2 R-6)

## Decision

The edge reads radar and ADS-B in **ASTERIX**, the EUROCONTROL standard for surveillance data, through a small decoder of our own (`crates/asterix`, no dependencies).

| Category | Source | Edition read | Specification |
|---|---|---|---|
| **CAT048** | Monoradar target reports (radar) | **1.32** (2024-07-01); was 1.31 until FD-2 | EUROCONTROL-SPEC-0149-4 |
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
| 048 | 3 | I048/020 first extension (FD-2) | ME, MI, **FOE/FRI** (the Mode 4 interrogator's result) |
| 048 | 17 | I048/080 Mode-3/A code confidence (FD-2) | A low-quality pulse makes the squawk not valid |
| 048 | 18 | I048/100 Mode-C code and confidence (FD-2) | `iff.mode_c_fl`: the Mode C reply, decoded from Gillham code |
| 048 | 21 | I048/230 Communications / ACAS capability (FD-2) | Decoded and checked; not yet published (no field in v3) |
| 048 | 23 | I048/055 Mode-1 code (FD-2) | `iff.mode1` |
| 048 | 24 | I048/050 Mode-2 code (FD-2) | `iff.mode2` |
| 048 | 25 | I048/065 Mode-1 code confidence (FD-2) | A low-quality pulse makes Mode 1 not valid |
| 048 | 26 | I048/060 Mode-2 code confidence (FD-2) | A low-quality pulse makes Mode 2 not valid |
| 048 | 28 | Reserved Expansion Field, Appendix A ed. 1.13 (FD-3) | **MD5 / M5N SUM** (`iff.mode5_summary`) and **M4E** only; everything else in Mode 5 stepped over by length, never decoded |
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

## FD-2 (#469): IFF items and the edition 1.32 re-check

**How it was checked.** Every CAT048 item the edge reads (the SP-2 items and the FD-2 items) was compared field by field between the open `asterix-specs` definitions of editions 1.31 and 1.32, and the layouts, FRNs, the I048/090 sign and the I048/020 length were confirmed against EUROCONTROL's own edition 1.32 PDF (`eurocontrol-cat048-part4-edition-1-32.pdf`, public download). No controlled document was sought or read.

| Item | Edition 1.31 → 1.32 | What the decoder does now |
|---|---|---|
| I048/010, /140, /040, /070, /220, /240, /161, /200 | Layouts and lengths unchanged (1.32 adds notes to I048/070 only) | Unchanged |
| **I048/090** | 1.32 states the flight level is **signed, LSB 1/4 FL in two's complement form** (with a note) | Already decoded as 14-bit two's complement. **Open item 2 settled: signed.** Tested at FL -10 and the extremes |
| **I048/020** | Three extensions added (ACAS X version and PO capability; PO active and Basic Dataflash; IRM): **up to 6 octets** | A 7th octet is refused; spare bits in octets 3, 5 and 6 are refused. The new extensions are stepped over, not used |
| I048/030 | Warning/error value 37 added (duplicate Mode 5 PIN) | Not read (refused, as before) |
| I048/050 | Note added (alternative Mode 2 in the Reserved Expansion Field) | Read as specified; the RE is FD-3 |

**From the report to the track message** (`iff` block, telemetry.track.v3):

```text
 I048/055 + /065   Mode 1   V=0, G=0, no low-quality pulse ──► iff.mode1    "73"     else null
 I048/050 + /060   Mode 2   V=0, G=0, no low-quality pulse ──► iff.mode2    "1234"   else null
 I048/070 + /080   Mode 3/A V=0, G=0, no low-quality pulse ──► iff.mode3a   "7000"   else null
 I048/100          Mode C   V=0, G=0, no low-quality pulse,
                            a valid Gillham code in -1,000 … 126,700 ft ──► iff.mode_c_fl 350 else null
 I048/020 FOE/FRI  01 friendly ► VALID · 10 unknown ► INVALID · 11 no reply ► NO_REPLY · 00 / absent ► null
```

- A code the radar marks not validated, garbled, or with any low-quality pulse is **never shown as valid**: it is null in the message. A track keeps the last valid code until a newer valid one arrives, as it already did for the squawk.
- Mode C is the reply **as the transponder sent it** (Gray code, decoded here, checked against a table made by a separate method). The altitude in `kinematics` still comes from I048/090.
- ME (military emergency), MI (military identification) and I048/230 are decoded and checked, but **not published**: the v3 `iff` block has no field for them (Product Owner question in the FD-2 PR).
- IFF never sets `classification` (SP-5 Q2). NAD never interrogates and holds no IFF key (SP-5 Q3).
- A wrong length, a spare bit set or an unassigned value (I048/230 COM 5–7, STAT 6) refuses the record and its whole block, with a reason, counted like every other refusal.

**Synthetic data.** The scenario gives about one aircraft in three seeded Modes 1, 2 and a Mode 4 result, from a second stream of the same seed (so earlier seeds' traffic is unchanged), and every aircraft a Mode C reply and Mode S capability. Every report still has SIM set.

## FD-3 (#470): Mode 4 and Mode 5 summary only (Reserved Expansion Field)

**Specification.** CAT048 Appendix A, Reserved Expansion Field, **edition 1.13** (2024-12-01): EUROCONTROL's public PDF, checked against the open `asterix-specs` definition. No Mode 4 or Mode 5 waveform, cryptographic or STANAG / AIMS document was sought or read.

```text
 RE:  LEN (1, counts itself) │ items indicator (1, no FX): MD5 M5N M4E RPC ERR RTC CPC GEN48
       MD5  primary 1 octet:  SUM │ PMN POS GA EM1 TOS XP          (1 │ 4 6 2 2 1 1 octets)
       M5N  primary 2 octets: SUM │ PMN POS GA EM1 TOS XP │ FOM    (FOM 1 octet)
       M4E  1 octet:          spare (5) │ FOE/FRI (2) │ FX
                               ▲            ▲
                         read (summary)    stepped over by length: the bytes are never looked at,
                                           kept, logged or passed on. PMN = PIN, national
                                           origin, mission code (SP-5 Q3)
```

| Read | Becomes |
|---|---|
| SUM: M5 set, ID or DA set (an authenticated ID or data reply) | `iff.mode5_summary` **AUTHENTICATED** |
| SUM: M5 set, ID and DA clear | **NOT_AUTHENTICATED** (interrogated, no authenticated reply: never friendly, never blank) |
| SUM: M5 clear | null (no Mode 5 interrogation) |
| I048/020 FOE/FRI friendly, and M4E absent or friendly | `iff.mode4_result` **VALID** |
| I048/020 FOE/FRI friendly, M4E possibly / probably friendly or no identification | **null**: not certain, never shown as valid (as FD-2 treats any doubtful code) |
| I048/020 unknown target / no reply | INVALID / NO_REPLY, whatever M4E says |

ASTERIX's SUM does not tell "no reply" from "a reply that did not authenticate", so **NO_REPLY is never claimed for Mode 5** (Product Owner question in the FD-3 PR).

**Refused (the record and its whole block):** an RE item the edge does not read (RPC, ERR, RTC, CPC, GEN48); an RE length that does not match its items; an empty items indicator; MD5 with FX set or no subfield; M5N with a spare bit or an undefined second extension; a SUM spare bit; a SUM that reports a reply without an interrogation; MD5 and M5N disagreeing; an M4E spare bit or extension.

**Evidence only.** IFF never sets or changes `classification` (SP-5 Q2): no reply never makes a track HOSTILE, an authenticated Mode 5 reply never makes it FRIENDLY. The console shows IFF on the track label (`M1 73 M2 1234 M4 VALID M5 AUTH`), and its words are never FRIENDLY or HOSTILE.

## Open items

1. ~~**CAT048 edition 1.32** (2024-07-01) is the latest. This spike verified edition 1.31; check the items above against 1.32 before any real radar is connected.~~ **Closed by FD-2 (#469):** every item read is checked against 1.32; differences above.
2. ~~**I048/090 flight level sign:** decoded as 14-bit two's complement. Confirm against the EUROCONTROL PDF (the structured summary used for this spike did not state the sign).~~ **Closed by FD-2 (#469): signed**, two's complement, as edition 1.32 states.

## Product Owner review

- [ ] Editions and items as listed
- [ ] Fail-closed rule: unknown items refuse the record; a bad record refuses its block
- [ ] Own decoder, no new dependency
