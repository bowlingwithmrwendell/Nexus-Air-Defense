# ADR-018 — Re-homing a lost site's sensors to its neighbour

**Story:** RH-1 (#372), amended by RH-2 (#373) · **Status:** Proposed (built; for Product Owner review) · **Date:** 2026-12-03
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
- **Not in RH-1:** capacity and all-or-none (RH-2, below), return home (RH-3), and applying `carry_ids` in the core's picture (with CORE-6).

## Amendment 1 — RH-2 (#373): the neighbour's capacity rule

**Date:** 2026-12-03 · **Blueprint:** 3.4 (750 tracks per edge, SC-1), 4.5 · **Tests:** `crates/rehome` (7 more unit tests), `test-harness/tests/test_rh2_capacity_services.py`

A neighbour takes a lost site's feeds only if all of the site's tracks fit within its rated 750, on top of the tracks it already holds. Otherwise it takes none of them.

```text
 site host beacon (every 50 ms, HMAC): ... · can serve · tracks held now (new)
 site lost ─► incoming = the largest count a serving host last sent
 neighbour, at its turn, under its tracking lock:
    own = tracks it holds now (SC-1's measure)
    own + incoming <= 750 ─► CLAIM: rehome_decision, then RH-1's claim (all the signed sensors)
    otherwise              ─► DECLINE: rehome_decision, audit DENY, decline written by the route;
                              nothing registered, nothing bound, no own track touched
 rank 2 goes at its 500 ms turn, or AT ONCE when rank 1 has declined
 every signed neighbour declined ─► rehome_no_neighbour_room + P1 (once); nobody claims;
                                    CORE-6 marks NO COVERAGE within 1 s of the site being lost

 worked example:  own 600 + incoming 200 = 800 > 750 ─► declines
                  own 550 + incoming 200 = 750 = 750 ─► claims (the rating itself is room)
```

1. **Where the lost site's count comes from: its own signed beacon.** The N-7 heartbeat that RH-1 uses as the beacon has a last field for replication progress that a beacon never used (it was always 0). In the beacon it now carries the host's track count, with the top bit set to say a count is there. The field sits inside the beacon's HMAC, so only a holder of the site's beacon key can state it; a changed count fails the tag and the beacon is refused. The wire format and length are unchanged, so N-7 itself is untouched.
2. **Last-known, safe side.** The neighbour keeps, per host, the count from that host's last beacon that said "can serve". The site's count is the larger of the hosts' counts (primary and standby hold the same tracks). A host that stands down keeps the count it last served with.
3. **Missing information never becomes a re-home.** If no host has served, or a host served without a count (an RH-1 beacon), the count is unknown and the neighbour declines with `REHOME_LOAD_UNKNOWN`. Nobody claims, so the core waits for CORE-6's deadline and declares NO COVERAGE. There is never a false "re-homed".
4. **All or none; own tracks are never dropped.** The check runs before anything is registered or bound, under the same lock that holds the neighbour's tracks. A decline touches nothing; a claim takes every signed sensor, as RH-1. After a claim, the site's sky may grow past 750; N-9's overload rule then applies (an alarm; every report still processed, no track dropped).
5. **No waiting on a neighbour that said no.** A decline is written next to the feed route (`<route>.declined.<node>`; on staging, held by the site's feed switch with the route). A lower-ranked neighbour goes as soon as every neighbour above it has declined, instead of waiting its 500 ms. Only a signed neighbour may decline. A forged decline could only make rank 2 try earlier: rank 2 still checks its own room, and the claim stays atomic.
6. **Logged with the counts.** Every decision is a `rehome_decision` event: decision, reason, own, incoming, limit, total and the sum in words ("own 743 + incoming 8 = 751 > 750"). `sensors_rehomed` and its audit carry the same counts. A decline is audited (DENY, `REHOME_NO_ROOM` or `REHOME_LOAD_UNKNOWN`). When every signed neighbour has declined, exactly one of them (the first to see it, by an atomic create next to the route) raises `rehome_no_neighbour_room` and a P1.

### Measured (services target, 20 runs in a row, all passed)

| Case (neighbour's own tracks from the edge's simulated feed; the site held 8) | Result |
|---|---|
| Rank 1 holds 743 (743 + 8 = 751 > 750): declines; rank 2 takes | rank 2's `sensors_rehomed` 141–179 ms after the second host was lost; 0–26 ms after it saw the loss (RH-1's wait for rank 1 is 631–680 ms) |
| Both too full (totals 751 and 755): both decline | nobody claims; exactly one `rehome_no_neighbour_room` and P1; every own track kept |
| Rank 1 holds 742 (742 + 8 = 750): claims | `sensors_rehomed` 131–180 ms after the loss; every own track kept |

In every run nothing was bound at a neighbour that declined, and none of its own tracks was dropped.

### Open points for the Product Owner

- **Telling the core "no neighbour has room".** The core's coverage rule (CORE-6) already has a "no neighbour available" input that declares NO COVERAGE at once. Nothing feeds it yet, and nothing tells the core about RH-1's `sensors_rehomed` either: neighbours and the core are not connected for re-homing. RH-2 relies on CORE-6's deadline (fail safe: NO COVERAGE within 1 s of the core declaring the site lost). The proposed signal for a follow-up story: the neighbour that raises `rehome_no_neighbour_room` puts a "no neighbour has room" note inside its next sealed batch to the core (AES-GCM and HMAC in the key store, N-4/SC-2). The core accepts it only from an edge listed as that sector's neighbour, and only for a sector it already holds LOST. A missing or unproven note changes nothing: the deadline still applies.
- **A cut between a healthy site and its neighbour** (RH-1's open point) is unchanged by RH-2. A neighbour with no room never takes the feeds, so a cut cannot move them to a full neighbour.
- **Stale declines.** The decline markers belong to one loss of the site. Clearing them (with the route) when the site returns is RH-3's controlled return.

## Amendment 2 — #394: keeping track IDs in the core's picture

**Date:** 2026-12-03 · **Blueprint:** 4.5 · **Tests:** `crates/system-picture/tests/rehome_ids.rs` (8), `services/core/src/intake.rs` (1, with CORE-6's real coverage rule)

```text
 site LOST (CORE-6) ─► its tracks stale; a stale track is never joined by kinematics (CORR-1)
 REHOMED (neighbour N) ─► Picture::rehomed(site edges, N, last heard)
    the site's stale tracks wait; N's new tracks (also those that came before the core heard
    of the re-home) go through carry_ids (gate 5 km, positions flown to one time):
      same discrete Mode 3/A code, once on each side ─► the old SYS-ID, live through N
      anything else ─► a new SYS-ID; the old one stays stale and times out (20 s)
 LIVE (the site's own edge back) ─► Picture::site_back
```

1. **Where:** in the core's system picture (`crates/system-picture`), driven by CORE-6's coverage changes. The core runs the matching whenever its coverage rule reports REHOMED; telling the core about a re-home is RH-4 (#420).
2. **Only the Mode 3/A part of the rule applies today.** `telemetry.track.v2` carries no 24-bit aircraft address (`additionalProperties: false`), so the core cannot match by address. Aircraft without a discrete code always get a new ID (safe side).
3. **A stale track is never joined by kinematics, and a frozen member never splits a live aircraft.** Before #394, a new track near a stale one could take its ID by CORR-1's motion gate (a guess), and a live aircraft drifting from a lost site's frozen member could be split off under a new ID.
4. **A track that arrived before the core heard of the re-home** is a new track for that short time. If it is a certain match, it then takes the old ID and its short-lived ID is retired (`track_id_kept` with `replaces`).
5. **A track the neighbour already had** keeps its own live ID. Its code still counts when the core checks that a code appears only once.

## Amendment 3 — RH-4 (#420): neighbours tell the core

**Date:** 2026-12-03 · **Blueprint:** 4.5 · **Tests:** `crates/core-state` `rehome_notes` (10 unit tests), `crates/rehome` (2), `crates/track-link/tests/link.rs` (1, key store), `services/core/tests/run.rs` (3, the shipped core over mTLS NATS), `services/edge/tests/run.rs` `rh4` (2, the neighbour edge itself, harness build)

The signal RH-2 proposed, built. The neighbour that re-homed a site (`sensors_rehomed`), or the one that saw that no signed neighbour has room (`rehome_no_neighbour_room`), puts a note inside a sealed batch of its own to the core. The core acts on it only for a listed neighbour and only once it holds the sector LOST itself.

```text
 neighbour edge                                           core (shipped nexus-core)
  sensors_rehomed / no room ─► note {nad.rehome-note.v1, kind, site}
     sealed into a batch with ITS OWN link keys (N-4) ═══ mTLS bus ═══► intake: every N-4 check
     retried every 100 ms until confirmed (≤ 5 s)                       │ sender = the batch's keys,
                                                                        │ never a name in the note
     the note desk: well formed? batch ≤ 10 s old? sector watched? ◄────┘
                    signed list held for it? sender in that list?      any "no" ─► refused, audit DENY
                    the core itself holds the sector LOST?
                      not yet (it still hears the site) ─► HELD ≤ 1.2 s, nothing changes
                         LOST within the hold ─► applied at that moment; else refused, audit DENY
                    sensors_rehomed ─► REHOMED (CORE-6 rehomed()): the site's tracks live again
                    no room         ─► NO COVERAGE at once (set_neighbour_available(false))
 no note at all ─► CORE-6's deadline, unchanged: NO COVERAGE within 1 s of the loss
```

1. **The core learns the signed neighbour lists from the same signed site configurations RH-1 uses**, verified with the same configuration key (`NAD_MODE_KEY`): `NAD_REHOME_SITES=SECTOR=/path/site.json;…`. Each file must verify, be for that sector (`site_id` = the sector in `NAD_SITES`), and list exactly that sector's edges as its hosts. Anything else stops the core before it subscribes (fail closed). A watched sector without a list is reported at start as a Caution (`REHOME_NOTES_OFF`); notes for it are refused and its NO COVERAGE waits for the deadline. On staging the files come with the rest of the signed configuration; nothing new is signed.
2. **Who sent it comes from the seal, not the note.** The note names only the site and what happened. The sender is the edge whose N-4 keys sealed the batch (and whose subject it came on). A forged note (keys the core does not trust) is refused at N-4 like any forged batch; a real edge that is not in the site's signed list (or is one of the site's own edges) is refused with `REHOME_NOTE_NOT_LISTED`.
3. **Only once the core itself holds the sector LOST — so a note waits for it, briefly.** The neighbour sees a loss from 50 ms beacons (~170 ms) and re-homes within ~150–700 ms; the core needs 1 s of silence (CORE-6). So a true note nearly always arrives while the core still holds the sector LIVE. It is **held**, changing nothing, for at most `NOTE_HOLD_MS` = 1.2 s (the core's 1 s silence rule plus a tick and margin): applied the moment the core declares the sector LOST, refused (`REHOME_NOTE_NOT_LOST`, audited) if it does not. A note is therefore applied only with two witnesses: the neighbour's decision and the core's own silence. Measured on the real edge and intake: notes arrive ~150 ms after the site goes quiet and are held ~800 ms.
4. **What each note does.** `sensors_rehomed`: REHOMED with that neighbour, the site's edges no longer listed as lost, so their tracks are no longer shown stale (also ends a NO COVERAGE already declared). `rehome_no_neighbour_room`: NO COVERAGE at the moment of the loss, with CORE-6's every-console WARNING and P1, instead of ~900 ms later at the deadline. "No room" is about one loss: it is forgotten when the site's own edge speaks again.
5. **Refused, audited, nothing changed:** malformed, older than 10 s (`REHOME_NOTE_STALE`, e.g. replayed from a buffer long after), an unwatched sector, a sector without a signed list, an unlisted sender, a LIVE sector after the hold, a sector already re-homed to another neighbour. A repeat of the same neighbour's note is accepted with no change (no false alarm on a retry).
6. **Where it runs.** The core side is in every build of `nexus-core` (`nexus_core_state::rehome_notes`). The neighbour side runs where RH-1 and RH-2 run today, the edge's harness build (`rehome_watch` with `core`: the bus files and the node's link key id); it uses the shipped `nexus_uplink::Sender::send_notes` and `nexus_track_link::seal_batch_with_notes`. When re-homing moves into the shipped edge, the note can ride in its next track or presence batch with the same call.
7. **For RH-5 (#421).** The same desk answers "is this site LOST?" only to an edge in that site's signed list (`NoteDesk::lost_for`); how the neighbour asks is RH-5's.

### Measured

| Path | Shipped core (test seals the neighbour's batch with the edge's own library call) | Real neighbour edge → real intake + the core's desk |
|---|---|---|
| `sensors_rehomed` | REHOMED 0 ms after `site_lost`; 0 tracks shown stale; no NO COVERAGE | note sent 6–10 ms after the decision (1 try); held ~800 ms; REHOMED 0 ms after `site_lost` |
| `rehome_no_neighbour_room` | NO COVERAGE 0 ms after `site_lost` (deadline alone: ~900 ms) | NO COVERAGE 0 ms after `site_lost` |

### Open points for the Product Owner

- **The hold (1.2 s) is a choice.** The alternative, refusing any note for a sector not yet LOST, would refuse every true note (they arrive first). The hold changes nothing until the core's own silence agrees.
- **A cut between a healthy site and its neighbour** still moves the feeds at the edge (RH-1's open point; RH-5's second witness). The core does not follow such a neighbour: the site still speaks, so its note is refused after the hold, and the sector stays LIVE.

## Amendment 4 — RH-3 (#374): return home

**Date:** 2026-12-03 · **Blueprint:** 4.5 · **Decision:** Q2 (Product Owner, 2026-12-02: a supervisor approves after the site's edge is healthy for 60 s, as N-8) · **Tests:** `crates/rehome` (6 more unit tests), `crates/ingest` (2), `crates/system-picture/tests/return_home.rs`, `test-harness/tests/test_rh3_return_services.py`

```text
 neighbour holds the feeds ─► keeps reading the site hosts' beacons (SiteHealth)
    a beacon must be newer than any seen before the loss: the beacon sequence now starts
    from the clock, so a restarted host counts on above its old numbers and a replay is refused
 site healthy (a host serving, never 3 missed beacons) for 60 s ─► return_ready
 rehome_return by a named ATC_SHIFT_SUPERVISOR ─► return_approved + audit ALLOW (by name)
    anyone else, no name, not ready, not the holder ─► return_refused + audit DENY (by name)
 still healthy? ─► release the route (RH-2's decline markers cleared with it) ─► sensors go home
    the neighbour keeps the sensors bound (make before break); it stops watching the
    sensors the re-home added (only those), so they are not reported silent there
 healthy for RETURN_CONFIRM_MS (2 s) ─► unbind ─► sensors_returned (approved_by)
    + audit ALLOW + ADVISORY
 the edge drops before the switch ─► the 60 s start again; approval refused (not ready)
 the edge drops during the confirmation ─► the sensors are registered again and the route is
    claimed back at once; bindings were never dropped ─► return_aborted + audit DENY + CAUTION; the feeds stay on the neighbour
 other neighbours (declined, stood back): once nobody holds the feeds for a confirmation
    window and the site is healthy for 60 s ─► clear RH-2's markers, watch the site again
```

1. **Who approves:** only `ATC_SHIFT_SUPERVISOR`, the same role as CORE-5's failback. Every answer is audited with the person's name as the actor (`EDGE_SENSORS_RETURN`). In the harness the request arrives as `rehome_return`; on staging it comes from the supervisor's console.
2. **No track break:** at the edges, the neighbour keeps the site's sensors bound until the site has carried its feeds for the confirmation window. At the core, CORR-1 joins the site's new tracks to the system tracks the neighbour's reports hold, so every aircraft keeps its system ID.
3. **Beacon sequence from the clock.** Before RH-3, a restarted host began again at sequence 1, so its beacons looked like replays (or a replay looked like a restart). The sequence now starts from the clock in microseconds. The format is unchanged and still inside the HMAC.
4. **Only the sensors the re-home added are removed** at the neighbour. A sensor the neighbour already had stays. A neighbour that lost the race to claim no longer keeps the site's sensors registered (they would only be reported silent there).
5. **The watch starts again** after a return, so a second loss re-homes as the first did.
6. **Redone on current main (2026-12-17)** after #450 was reverted (#543): the same design, rebased onto RH-5's witness. A return does not need the core's witness; the site's own beacons decide, as above.

## Amendment 5 — RH-5 (#421): a second witness before re-homing

**Date:** 2026-12-04 · **Blueprint:** 4.5 · **Decision:** Product Owner, 2026-12-03 (from RH-1's open risk) · **Tests:** `crates/rehome` (6 more unit tests), `crates/core-state` (1), `crates/track-link` (1), `services/edge/tests/run.rs` (`rh4::rh5_*`: 4, real edge, bus and key store) · Numbered 5: RH-3 (#450) takes Amendment 4.

```text
 core (CORE-6 rule) ─► WitnessPost: each sector with a signed list, to each signed neighbour,
    every 250 ms and at once on a change: {site, LIVE|LOST|NO_COVERAGE|REHOMED, silent_ms}
    sealed with THAT neighbour's own N-4 link keys (envelope nad.core-witness.v1, bound into
    the AES-GCM associated data) ─► nad.witness.<neighbour>
 neighbour: opens it with its own keys (subject, edge, key, tag, HMAC, addressed to it,
    age ≤ 2 s, skew ≤ 1 s, once only); anything else says nothing (counted, logged)
 beacons say the site is lost (~170 ms) ─► wait for the core (judge_witness):
    core says LOST / NO_COVERAGE / REHOMED, received after the loss, ≤ 750 ms old
        ─► AGREE: claim; RH-2's room check and RH-1's hold-off count from the agreement
    1.5 s after the loss, the core still hears the site (LIVE, silent < 1 s)
        ─► no claim · audit DENY REHOME_WITNESS_SITE_LIVE · ADVISORY naming the cut link
    1.5 s after the loss, nothing current from the core
        ─► no claim · audit DENY REHOME_WITNESS_MISSING · CAUTION; CORE-6 gives NO COVERAGE
 rehome_witnesses {verdict, beacons{…}, core{says, silent_ms, age_ms}, waited_ms} is logged;
 sensors_rehomed and its audit carry the same evidence
```

1. **The witness is the core's own coverage rule** (CORE-6's silence of 1 s), not a new detector. A cut between a healthy site and its neighbour no longer moves the feeds: the site's sealed presence still reaches the core.
2. **Authenticated with keys the core already holds.** Each neighbour's N-4 link keys are symmetric, and only the core and that neighbour hold them, so a statement that opens with them comes from the core. The neighbour never seals a witness. Its own batches cannot be replayed to it as one, because the envelope name is bound into the seal.
3. **Signed opt-out.** The site's signed configuration may say `"witness": "none"` (beacons only, as RH-1). The default when the field is absent is `"core"`, and any other value is refused. Only the configuration key can drop the witness.
4. **Core unreachable (refinement):** stay safe. No claim, and CORE-6 declares NO COVERAGE within 1 s of its own loss. Product Owner to confirm (the other option was "beacons only after a stated time").
5. **Timing:** the core declares LOST about 1.0–1.05 s after the site's last sealed message. Rank 1 claims then; rank 2 claims after its 500 ms hold-off, counted from the agreement. Both are inside the 2 s budget (measured in `rh5_the_neighbour_claims_when_the_core_agrees_and_within_2_s`). RH-4's note now always arrives after the core's own LOST, so it is applied at once and never held.
6. **Shipped core:** posts on its own thread. A bus failure raises a Caution at most once a minute, and the coverage loop never waits. A signed neighbour without link keys in `NAD_TRUSTED_EDGES` raises a Caution (`REHOME_WITNESS_NO_KEYS`); such a neighbour never claims.
