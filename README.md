# Nexus Air Defense

**Killette Industries — technical architecture blueprint and failover test harness**

Nexus Air Defense is an air-gapped, geo-distributed private cloud network for airspace surveillance, completely segregated from the public internet. Hardened edge nodes at radar and sensor sites process telemetry locally, and a multi-region active-active command core provides global airspace visibility and operator command interfaces.

This repository holds two things:

| Path | What it is |
|---|---|
| [`Architecture.MD`](Architecture.MD) | The technical architecture blueprint |
| [`test-harness/`](test-harness) | Automation for the Failover & Resilience Test Plan |
| [`.github/workflows/`](.github/workflows) | CI that runs the harness on every push and pull request that touches it |

## The blueprint at a glance

| Section | Covers |
|---|---|
| 1. System Overview | Deployment topology: regional edge nodes, central aggregation and command core, source control and CI/CD |
| 2. Functional Requirements | Telemetry ingestion and edge processing (≤ 50 ms), predictive analytics, zero-trust identity and auditing, operator dashboards (≥ 10 Hz) |
| 3. Core Data Schemas | `telemetry.track.v1`, `system.health.v1`, `security.audit.v1`, and 3.4 System Scalability (5,000-track US standard baseline) |
| 4. Failover & Resilience | 4.1 edge islanding, 4.2 N+1 edge failover, 4.3 multi-region core failover, 4.4 security breach containment |

Key targets from Section 4:

| Protocol | Trigger | Response target |
|---|---|---|
| 4.1 Edge islanding | Backhaul loss > 5 % for 500 ms, or WAN severed | ISOLATED mode in ≤ 100 ms; 72 h encrypted buffer |
| 4.2 N+1 edge failover | 3 missed heartbeats or HSM attestation failure | Standby takes over in ≤ 150 ms |
| 4.3 Core failover | Site outage or failure score > 0.85 | RTO ≤ 5 s, RPO = 0 |
| 4.4 Breach containment | Bad mTLS cert, failed verification, unauthorized binary | Token revocation, isolation, forensics snapshot, P1 alert |

## The test harness

The harness automates the Failover & Resilience Test Plan: **59 cases** (35 for Section 4, 16 gap-analysis cases, 8 for Section 3.4 scalability).

| Mode | Cases | What happens |
|---|---|---|
| Auto | 33 | The harness injects the fault, measures the response and decides pass/fail |
| Hybrid | 21 | The harness injects and measures; a tester confirms and signs off |
| Manual | 5 | A tester runs the case from a printed run sheet |

Every case runs 3 times and the worst result is reported. Load runs use the 5,000-track baseline.

### Run it

```bash
cd test-harness
pip install -r requirements.txt
pytest                  # whole suite against the simulator (~3 s)
pytest -m auto          # only automated cases
pytest -m "not slow"    # skip the 72 h buffer and 8 h soak runs
pytest -k "4_4"         # one section
python -m nexus_harness.runsheets --mode manual --out runsheets   # manual run sheets
```

Against staging (once it exists):

```bash
cp config/staging.example.yaml config/staging.yaml   # fill in hosts, BMCs, event collector, hooks
export NEXUS_SSH_KEY=~/.ssh/nexus-test
pytest --target=staging --site=config/staging.yaml
```

Each run writes one evidence file per case to `evidence/<run-id>/<test-id>.json`.

### Current status

43 of 59 cases are automated. Staging is not built yet, so tests run against a reference simulator on a virtual clock. Passing against the simulator proves the tests and the harness, not the real system. Four TBD cases are recorded as expected failures until the team decides the intended behavior.

See [`test-harness/README.md`](test-harness/README.md) for the full layout, status by section, and next steps.
