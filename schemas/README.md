# Schemas — single source of truth

The blueprint data schemas (`Architecture.MD` section 3) and the aerodrome reference bundle (FR-1.4) live **only here**.

| File | Blueprint | Used by |
|---|---|---|
| `telemetry.track.v1.json` | 3.1 Airspace track telemetry (version 1, kept for the record) | replaced by v2 |
| `telemetry.track.v2.json` | 3.1 Airspace track telemetry, version 2: unknown squawk and altitudes are null (2026-11-25) | still read by the core and the picture during the change to v3 |
| `telemetry.track.v3.json` | 3.1 Airspace track telemetry, version 3: the `iff` block replaces `iff_squawk`; every IFF field null when not received (FD-1, #468) | edge → core telemetry stream (N-2, N-4) |
| `system.health.v1.json` | 3.2 Node health | health stream, failover decisions |
| `security.audit.v1.json` | 3.3 Security audit event | WORM security log |
| `aero.reference.v1.json` | FR-1.4 Aeronautical reference data (ADR-005) | `nasr-bundle` (R-1) → signed import (R-2) → edges (R-3) |
| `sensor.health.v1.json` | FR-1.1, FR-4.2: one sensor's health, CAT034 radar status and LF-2 feed figures (FD-4, #471; SP-5 Q4) | edge → core on `nad.sensor.<edge>`, N-4 sealed; never read by the FR-2.2 predictor |

- **Rust services** embed these files at build time through `crates/schemas` (`include_str!`).
- **Test harness** reads them from disk through `test-harness/nexus_harness/schemas`.
- `test-harness/tests/test_schema_source.py` fails if a copy appears anywhere else.

To change a schema, edit it here, bump `schema_version` and the file name (for example `telemetry.track.v2.json`), and update the blueprint in the Google Doc first.
