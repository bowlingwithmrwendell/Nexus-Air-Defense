# OurAirports `airports.csv` — rows with an IATA code

Test data for R-5 (#132): IATA display labels, in `test-harness/tests/test_r5_iata_labels.py`.

| | |
|---|---|
| Publication | OurAirports open data, `airports.csv` (github.com/davidmegginson/ourairports-data, `main`) |
| Fetched | 2026-11-28, by Claude from the build workspace (raw.githubusercontent.com) |
| Licence | Public domain (OurAirports: "released to the Public Domain"; "no guarantee of accuracy") |
| SHA-256 of the full `airports.csv` | `fe8548a0c8c63e868ab9575614d7ebc14c625119c1e4d2b065432ed930ce00fb` (12,765,133 bytes, 86,396 rows) |
| Stored here | only the 9,054 rows with an `iata_code`, every column, header first, gzip-compressed |
| SHA-256 of the stored rows (uncompressed) | `c7279260755b8e125f027d468bb0b576fb3feeb29644e149a038bd5afd52b295` |

Only rows with an IATA code can give a label, so keeping just those changes no label. Used for
display labels only, never for positions, keys or safety logic (ADR-005). Public reference data
only: no sensor, track or operational data.
