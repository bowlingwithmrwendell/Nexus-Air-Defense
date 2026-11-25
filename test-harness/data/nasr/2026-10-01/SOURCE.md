# FAA NASR APT_BASE.csv — cycle effective 2026-10-01

Test data for R-1 (#128): the real-cycle test in `test-harness/tests/test_r1_aero_reference.py`.

| | |
|---|---|
| Publication | FAA NASR 28-day subscription, effective 2026-10-01 (`28DaySubscription_Effective_2026-10-01.zip`) |
| File | `CSV_Data/01_Oct_2026_CSV.zip` → `APT_BASE.csv`, stored here gzip-compressed |
| Licence | Public domain: the FAA states all its digital products are public domain (ADR-005 section 3) |
| Supplied by | Product Owner, 2026-11-25 (this workspace cannot reach faa.gov) |
| SHA-256 of the subscription zip | `359c5fa7b164cc161b1ecbc6fc4aa8bacbadcbfd4336cf530e5c57e415c1798b` |
| SHA-256 of `APT_BASE.csv` (uncompressed) | `799c7bcc78cda2fd360324858ca268b8ce1bc570d669a68fe7cdddf0d4bd8d16` |
| Rows | 19,427 aerodromes |

Public reference data only: no sensor, track or operational data. This cycle has expired; it is
kept as a fixed test input, never loaded as a live register.
