# ADR-018 — Re-homing a lost site's sensors to its neighbour

**Story:** RH-1 (#372) · **Status:** Proposed (built; for Product Owner review) · **Date:** 2026-12-03
**Blueprint:** 4.5 (re-home within 2 s) · **Builds on:** ADR-010 (N+1 standby, signed heartbeats), ADR-013 (signed configuration), Q1 (Product Owner, 2026-12-02: ranked list of up to two neighbours in the site's signed configuration) · **Tests:** `crates/rehome` (14 unit tests), `test-harness/tests/test_rh1_rehome_services.py` (TC-G-10 neighbour path)

## Context

When a site loses both edge hosts, its sensors must be live at a neighbour within 2 s (4.5). Q1 says the neighbour comes from a ranked list of up to two in the site's signed configuration, and the first that can take the feeds takes them. "Can take" is RH-2's capacity rule (750 tracks, all or none). In RH-1 the first reachable neighbour takes them. NO COVERAGE and stale tracks in the core are CORE-6.

## Decision

```text
 site's signed configuration (P-256, the configuration key, OP-1's form)
    site_id · hosts · neighbours (ranked, 1-2) · sensors and their secondary-path sources
 site hosts ── beacon every 50 ms (N-7 heartbeat format, HMAC in the key store) ──► neighbours
 neighbour: every host it has heard misses 3 beacons, or stands down ─► site lost (~170 ms)
    rank 1 claims the site's feed route at once; rank 2 only after 500 ms
    the claim is atomic: the first claim wins; a node not in the signed list cannot claim
    winner: registers and binds exactly the signed sensors and sources ─► sensors_rehomed,
            security.audit.v1, P1 to Security Operations and ATC Shift Supervisors
    loser:  rehome_stood_back; binds nothing
```

1. **Who decides the site is lost: each neighbour.** It runs one N-7 detector per site host on the host's beacon. The beacon says whether the host can serve (primary or standby with good attestation). The site is lost when every host the neighbour has heard is gone or stood down. A site never heard is never reported lost.
2. **Only signed neighbours.** A neighbour verifies the site's configuration when it starts watching and refuses if it is unsigned, altered, signed by another key, for another site, or does not list it. Each refusal is audited (DENY). A refused node never watches, so it never takes anything. The feed route also refuses a claim from an unlisted node.
3. **First reachable, in rank order, without a coordinator.** Rank 1 claims as soon as it sees the loss. Rank 2 waits 500 ms, then claims only if nobody has. The claim is an atomic create, so exactly one neighbour gets the feeds, even if rank 1 is late.
4. **Nothing guessed at the neighbour.** It takes only the sensors and sources in the signed configuration. A sensor that clashes with one it already has (same SAC/SIC, different kind or position) stops the whole move: P1 and audit, nothing bound.
5. **The secondary feed path is simulated** in the harness as a route file the sensors follow, like N-7's virtual IP. On staging it is the site's feed switch, which holds the same signed configuration.
6. **Track IDs (#394).** `carry_ids` keeps a site's track ID when the aircraft is certain: the same 24-bit address, or else the same discrete Mode 3/A code within a distance gate, found exactly once on each side. Anything ambiguous gets a new ID. Unmatched old IDs are listed to be shown stale. It runs where the site's last-known tracks are, in the core, together with CORE-6's stale tracks.

## Measured (services target, 20 runs in a row, all passed)

| | From the second host lost to `sensors_rehomed` |
|---|---|
| Rank 1 takes | 130–152 ms |
| Rank 1 down, rank 2 takes | 630–671 ms |

In every run, the sensors' datagrams were tracks at the neighbour within 2 s.

## Consequences and open points

- **A cut between a healthy site and its neighbour** looks like a lost site to that neighbour. It would take the feeds, and the site would lose them. No picture goes dark, and RH-3 (return home) moves them back. A second witness, such as the core also hearing nothing from the site, would prevent this. That is a Product Owner choice for RH-2 or RH-3.
- **The beacon key is shared** by the site's hosts and its signed neighbours (key ceremony). A neighbour could forge "alive" beacons, which would only delay its own re-home. It cannot move the feeds anywhere except to itself, and only if it is listed.
- **The signing key is the configuration key** (`NAD_MODE_KEY`), the same authority that signs each node's mode.
- **Not in RH-1:** capacity and all-or-none (RH-2), return home (RH-3), and applying `carry_ids` in the core's picture (with CORE-6).
