# FAA NASR — cycle effective 2026-10-29: aerodromes and Class B, C, D airspace

Test data for R-4 (#131): the real-cycle test in `test-harness/tests/test_r4_class_airspace.py`.

| | |
|---|---|
| Publication | FAA NASR 28-day subscription, cycle effective 2026-10-29 (expires 2026-11-26) |
| Supplied by | Product Owner, 2026-11-28 (this workspace cannot reach faa.gov) |
| Licence | Public domain: the FAA states all its digital products are public domain (ADR-005 section 3) |

| File here | From | SHA-256 (uncompressed) |
|---|---|---|
| `APT_BASE.csv.gz` | `29_Oct_2026_CSV.zip` → `APT_BASE.csv` (19,434 aerodromes) | `f1cfd7308f878a8385c3fc741b022c013ffef526414f1b8336d3834eed92ac22` |
| `CLS_ARSP.csv.gz` | `29_Oct_2026_CSV.zip` → `CLS_ARSP.csv` (962 rows, every `EFF_DATE` 2026/10/29) | `748b9bff0842e0fa6f929b17948369c0016d7868233baa8c2b5baced60ae65ec` |
| `Class_Airspace_DFW.shp.gz` | extract of `Class_Airspace.shp`, see below | `5386a2a89d9940003801dd3485df72a04ed6e28d3360faa5f7d106b37e7a0a6f` |
| `Class_Airspace_DFW.dbf.gz` | extract of `Class_Airspace.dbf`, see below | `990fc2db9f57e0bcfc642339fb9c7c42e7df4e7a4267f2276b2a29c076a0f6b6` |

**The full files** (in `class_airspace_shape_files.zip` → `Shape_Files/`, dated 2026-09-30, the same
day as the 2026-10-29 cycle's CSV change file; NAD83):

| | |
|---|---|
| SHA-256 of `29_Oct_2026_CSV.zip` | `60b072454319f166797c5f4667520e4cf9c54d2e4e5faffbcdbae846aea276da` |
| SHA-256 of `class_airspace_shape_files.zip` | `f0aaf277a13962b9e3081e4a71e14bd1fe570e32937824d1077df96c5ff11fd0` |
| SHA-256 of `Class_Airspace.shp` | `7ced945106939857da1bf5dbd72d769f24269701802dd6bbdb7580846a99bf06` (399,229,916 bytes, 5,621 PolygonZ records) |
| SHA-256 of `Class_Airspace.dbf` | `20251ad60666dfb3ad4c2888357ef7cf7766a743521878e6aa6cefe4225e6636` |

The full `.shp` is 400 MB, too large to keep in the repository. **The extract** holds every Class B,
C and D record whose bounding box meets longitude −100.5 to −94.5, latitude 30.5 to 35.0 (North
and Central Texas and southern Oklahoma, around the harness edge site near KDFW): 48 records,
134,405 vertices. Each record's shape bytes and attribute row are copied byte for byte; only the
file headers and record numbers are rewritten (`extract_class_airspace.py`, kept here). Extract
records 1–48 are full-file records 597 603 630 655 778 779 842 860 861 992 1067 1068 1187 1250 1267
2198 2243 2548 2924 3663 3898 3908 3909 3910 3969 3970 3971 4043 4044 4045 4072 4073 4088 4089 4238
4267 4270 4271 4272 4350 4412 4413 5295 5300 5305 5337 5457 5458.

**The shapefile carries no date.** Its cycle is taken from `CLS_ARSP.csv` of the same release, which
must match the register's cycle or no bundle is built.

Public reference data only: no sensor, track or operational data. This cycle has expired; it is
kept as a fixed test input, never loaded as a live register.
