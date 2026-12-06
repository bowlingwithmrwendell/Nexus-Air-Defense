# Nexus Air Defense — Failover & Resilience Test Harness

Automation for the **Nexus Air Defense Failover & Resilience Test Plan**: the 35 Section 4 cases, the 16 gap-analysis cases and the 8 Section 3.4 scalability cases (59 in total).

## How tests run

| Mode | Count | What happens |
| --- | --- | --- |
| Auto | 33 | The harness injects the fault, measures the response and decides pass/fail. |
| Hybrid | 21 | The harness injects and measures; a tester confirms on consoles or hardware and signs off. |
| Manual | 5 | A tester runs the case from its run sheet. The harness only prints the sheet. |

Every case runs **3 times** and the **worst** result is reported (plan exit criteria). All load runs use the **5,000-track US standard baseline** from blueprint Section 3.4.

## Quick start

Run everything from the `test-harness/` folder. CI runs the simulator suite on every pull request and every push to `main` (`.github/workflows/failover-tests.yml`).

```bash
cd test-harness
pip install -r requirements.txt
pytest                      # whole suite against the simulator (~3 s)
pytest -m auto              # only automated cases
pytest -m "not slow"        # skip the 72 h buffer and 8 h soak runs
pytest -k "4_4"             # one section
python -m nexus_harness.runsheets --mode manual --out runsheets   # printable manual run sheets
```

### Running against staging

```bash
cp config/staging.example.yaml config/staging.yaml   # fill in hosts, BMCs, event collector, hooks
export NEXUS_SSH_KEY=~/.ssh/nexus-test
pytest --target=staging --site=config/staging.yaml
```

The same tests run on both targets. On staging, faults are sent over SSH (the same commands as the manual run sheets) and results are read from the event collector's health and audit records. A test that needs something staging cannot do yet (for example the HSM fault hook) is reported as **skipped, with the missing capability named**, never as a pass.

Each run writes one evidence file per case to `evidence/<run-id>/<test-id>.json`: measurements, all three run values, the fault command used, and any tester sign-off still required.

## Layout

```
config/targets.yaml          every pass/fail number from the blueprint (one place to change)
config/staging.example.yaml  staging site template: hosts, BMCs, event collector, site hooks
catalog/test_catalog.yaml    all 59 cases: mode, flow, pass check, TBD/blocked flags
nexus_harness/
  target.py                  the one interface every test uses (sim and staging implement it)
  staging.py                 staging adapter: SSH fault injection + event-stream reader
  sim/simulator.py           reference simulator (virtual clock): 4.1, 4.2, 4.3, 3.4, gaps
  sim/security.py            zero-trust model for 4.4: mTLS, tokens, binaries, containment, WORM log
  schemas/                   JSON Schemas for telemetry.track.v1 and v2, system.health.v1, security.audit.v1, aero.reference.v1
  faults/                    exact tc/netem, ip, ipmitool, clock and disk commands
  evidence.py                3x repetition, worst-case reporting, evidence files, sign-offs
  runsheets.py               manual run sheets generated from the catalog
tests/                       one file per plan section; test_zz_plan_status.py keeps all 59 in view
```

## Status

| Section | Automated | Not yet automated |
| --- | --- | --- |
| 4.1 Islanding | 9 of 10 | TC-4.1-07 (needs staging disk access for the encryption scan) |
| 4.2 N+1 failover | 8 of 8 | — |
| 4.3 Core failover | 7 of 8 | TC-4.3-06 manual |
| 4.4 Breach containment | 8 of 9 | TC-4.4-06 manual |
| Gap analysis | 11 of 16 | G-02, G-03, G-06, G-15; G-16 manual (G-13 hybrid since HZ-5: services automated, staging run sheet) |
| Scalability 3.4 | 3 of 8 | S-03, S-04, S-05, S-06; S-07 manual |
| **Total** | **46 of 59** | 10 to build, 4 manual |

Against the simulator: **59 plan and harness checks pass, with 0 expected failures**. The 14 cases not yet automated or manual-only are listed as skips with the reason. `test_zz_plan_status.py` fails if the catalog stops matching the plan's 59 cases and 33/22/4 split.

The four gap cases that were TBD are now real pass/fail tests of the approved design decisions (`Design-Decisions.MD`, folded into `Architecture.MD`):

| Case | Checks |
| --- | --- |
| TC-G-01 (DD-01) | Fail closed: no login at an isolated edge; control only with hardware card + on-site supervisor co-sign, ≤ 15 min; revocation list applied first on reconnect |
| TC-G-07 (DD-02) | A score alone never fails over; Caution alert with "Fail over now" |
| TC-G-09 (DD-03) | > 250 ms for 1 s islands; 100–250 ms is DEGRADED; rejoin after 10 s at ≤ 100 ms |
| TC-G-10 (DD-04) | Neighbor takes the sensors in ≤ 2 s, else NO COVERAGE in ≤ 1 s |

TC-4.1-05 and TC-4.1-06 now check the Strict Access by Default principle (no cached logins; sessions read-only on islanding) instead of the removed 4-hour credential cache. TC-4.3-03 now requires a sustained, corroborated score.

## The simulator, and what comes next

Staging does not exist yet, so the tests run against `nexus_harness/sim`, a model of the blueprint behavior on a virtual millisecond clock (a 72-hour buffer run takes about a second). Where the blueprint is silent the simulator states its assumption in `ASSUMPTIONS`. Passing against the simulator proves the tests and the harness, **not the real system**.

Next steps:

1. **Staging hooks** — fill in `config/staging.yaml` and the site hooks (HSM fault, core outage, predictor override, consensus node stop, commit latency, telemetry sequence audit) as staging comes up.
2. **Remaining gap and capacity cases** — G-02 staged rollout, G-03 clock drift, G-06 spoofed tracks, G-15 alert storm, S-03 to S-06.
3. **Hybrid sign-off** — a short form that turns "awaiting tester sign-off" into passed or failed in the evidence file.

TBD cases (S-03 to S-05 today) record observed behavior and report `xfail` until the team decides the intended behavior; they never count as passed.
