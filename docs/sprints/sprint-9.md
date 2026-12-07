# Sprint 9 — Planning, Review and Retrospective

**Sprint:** 9 (feeds and releases) · **Dates:** Dec 7 – Dec 20, 2026 (Sprint 8 closed early, Dec 6) · **Status:** IN PROGRESS
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Dec 6, 2026 · **Program increment:** before PI-1 (Sprints 11–13)

## Sprint goal

**Richer feeds and a safe way to ship them:** tracks carry IFF results and sensor health, and a release can be built, signed and imported by two people. Return home (RH-3) is finished on current main.

## Scope (Product Owner decision, 2026-12-06: close Sprint 8 now, start Sprint 9 Monday; 42 points)

| Story | Points (Dev + Test) | Dev | Test | Depends on |
|---|---|---|---|---|
| RH-3 Return home, redone on current main (#374) | 3 + 2 = 5 | Shawm, Jerald | Srinivas | RH-1, RH-5 (done) |
| SP-7 Spike: approved failback can end with CORE-B still active (#467) | 2 + 1 = 3 | Jerald | AshokK | #466 |
| FD-1 Track schema v3 with an IFF block (#468) | 2 + 1 = 3 | Ashok | Biju | blueprint 3.1 (done Dec 6) |
| FD-2 IFF items from the radar (#469) | 3 + 2 = 5 | Ashok | Biju | FD-1 |
| FD-4 Radar service messages into sensor.health.v1 (#471) | 5 + 3 = 8 | Mohammed | Biju | — |
| RL-1 Release build and signed manifest (#475) | 5 + 3 = 8 | Gorge | AshokK | — |
| RL-2 Two-person release import at the core (#476) | 3 + 2 = 5 | Shawm | Srinivas | RL-1 |
| RL-7 Release keys: ceremony, rotation, expiry (#481) | 2 + 1 = 3 | Jerald | AshokK | — |
| Bug #465 Declutter panel hidden under the co-sign panel | 1 + 1 = 2 | Shawm | Srinivas | — |
| **Total** | **42** | | | |

Bug #465 moved from Ashok / Biju to Shawm / Srinivas (PO, Dec 6) so Ashok can start FD-1, which unblocks FD-2, FD-3 and FD-6.

### Capacity

| | Points |
|---|---|
| Committed | 42 |
| Planning average | 43.4 |
| Working days | 10 |

### Load by person

| Developer | Dev pts | | Tester | Test pts |
|---|---|---|---|---|
| Shawm | 1 + 3 + RH-3 half = 5.5 | | Biju | 6 |
| Jerald | 2 + 2 + RH-3 half = 5.5 | | AshokK | 5 |
| Mohammed | 5 | | Srinivas | 5 |
| Ashok | 5 | | | |
| Gorge | 5 | | | |

### Build order

```text
 day 1:   RH-3 on current main (Shawm, Jerald)   SP-7 time-boxed (Jerald)
          FD-1 ──► FD-2 (Ashok)   FD-4 (Mohammed)   RL-1 ──► RL-2 (Gorge, then Shawm)
          Bug #465 (Shawm) while RL-2 waits for RL-1    RL-7 (Jerald, after SP-7)
 week 2:  pull in by priority from Sprint 10 (FD-3, FD-6, FD-7, RL-3, RL-4, RL-6)
```

## Carried from the Sprint 8 retrospective

1. Merge only when every check is green; rust-ci required on main.
2. rust-ci runs build, clippy and test even when Formatting fails.
3. Merge main into an open branch at least daily.
4. `cargo check -p nexus-edge --features harness --all-targets` before an edge PR.
5. Decide on automating parent status on the board.

## Review: what was delivered

*To be written at the Sprint 9 Review.*

## Retrospective

*To be written at the Sprint 9 Retrospective.*
