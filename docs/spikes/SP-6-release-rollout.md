# SP-6 — Air-gapped release and staged rollout

**Story:** SP-6 (#386) · **Task:** #443 · **Sprint:** 8 (pulled in from Sprint 9 on 2026-12-03) · **Parent:** Feature 6 — Release & Deployment (#388), as decided in Q6 · **Dev:** Jerald · **Test:** AshokK
**Blueprint:** 1 (Source Control & CI/CD: "signed commits, and offline artifact mirroring for air-gapped deployment") · **Test:** TC-G-02 (common-mode bad release)
**Status:** Recommendation for the next refinement · **No code is built in this spike.**
**Rules applied:** public material only; synthetic data only (G-2 R-3, G-4); free tier only; no new dependency proposed without saying so (G-2 R-6); strict access by default, fail closed; "no outages is always the way to proceed" (Product Owner, 2026-11-30).

## Question

1. How does a **signed release** get from the build to an air-gapped site, and how does each node know it is genuine?
2. How does a rollout **halt after the first failed node and roll back**?
3. How do we make sure a site's **primary and its standby are never updated together**?
4. What do we reuse from what is already built, and which stories, sized, go to the next refinement?

## Recommendation in one line each

| Topic | Recommendation |
|---|---|
| **Signing** | Our own **P-256 release signatures made in the key store**, in the same `seal` / `open_wire` form as the aerodrome import (R-2) and the signed node configuration (OP-1). Metadata modelled on **The Update Framework (TUF)** roles: an offline root, a release role needing **2 of 3 people**, version numbers that only go up, and an expiry. No new dependency, nothing online needed to sign or verify |
| **Not chosen** | **GitHub artifact attestations** need GitHub Enterprise Cloud for a private repository (not free). **Sigstore keyless signing** needs the public Fulcio and Rekor services at signing time and a carried-in trust root that must be refreshed. Both are good tools; neither fits "air-gapped and free" as well as what we already have (Q1) |
| **Getting it across the gap** | Release bundle written **outside** to write-once media, checked at a kiosk, carried in, and brought in by the **two-person import** already built for aerodrome data (FR-1.4, ADR-005). Refuse unsigned, altered, older, expired or one-person imports, as there |
| **Inside the gap** | The core keeps the imported release in its own mirror. Every node **checks the signatures and hashes itself** before it installs; it never trusts the core's word |
| **On each node** | **Two install slots (A/B).** The new release goes into the spare slot; rollback is a restart into the previous slot, already verified and still on disk. The signed manifest also carries the **binary allowlist** (A-10 containment) and the **boot measurement baseline** (E-6 posture), so a good update is never mistaken for an attack |
| **Order at a site** | **Standby first, then a planned handover, then the old primary.** At every moment one host of the pair runs a release already proven on that site. The site refuses to start an update on one host unless the other is a healthy primary or standby (N-7, N-8) |
| **Order across sites** | Training environment first, then **one operational canary site**, then **one site pair at a time**. A site and its re-homing neighbours (ADR-018) are never updated at the same time |
| **Halt and roll back** | The first node that fails its health gate **halts the whole rollout at once** and is **rolled back automatically** to its previous slot. Resuming needs a person (Q5) |
| **Core** | Rolling update of the three-site core one server at a time, Raft leader moved away first, next server only when the stream is caught up (ADR-016, ADR-017) |

## The release path from build to site

```text
 OUTSIDE THE AIR GAP (private GitHub repo, free plan)                       │ AIR GAP │  INSIDE (air-gapped network)
 ──────────────────────────────────────────────────────                     │         │  ───────────────────────────────────────────────
 1. signed commit on main (branch protection) ─► tag vX.Y.Z                  │         │
 2. CI release build: cargo build --release --locked, vendored sources       │         │
    (cargo vendor), fixed build environment                                  │         │
 3. second, independent build from the same tag and vendored sources         │         │
    ─► SHA-256 of every artefact must match bit for bit (reproducible)       │         │
       mismatch ─► NO RELEASE                                                │         │
 4. release.manifest.v1  { version, floor, rollback_to, commit, expires,     │         │
      artefacts: [{name, size, sha256}], binary_allowlist, pcr_baseline,     │         │
      replication_frame_version, schemas }                                   │         │
 5. signed OFFLINE with the release keys in the key store:                   │         │
      2 of 3 release officers, each a different person (TUF-style threshold) │         │
 6. bundle = manifest + signatures + artefacts + vendored-source archive     │         │
      ─► write-once media ─► check-in kiosk: scan, re-hash, custody log ═════╪═════════╪══►  7. CORE: two-person import (release officer card
                                                                             │         │        + supervisor co-sign, as FR-1.4 / R-2):
                                                                             │         │        root-signed release keys? 2-of-3 signatures?
                                                                             │         │        every artefact hash? version > held? ≥ floor?
                                                                             │         │        not expired? ─► any NO: refused, audited
                                                                             │         │     8. held in the core's release mirror
                                                                             │         │        (JetStream object store, ADR-002/016)
                                                                             │         │     9. rollout plan, started by a release manager
                                                                             │         │        with a supervisor co-sign (Q5)
                                                                             │         │    10. EACH NODE pulls over the security link and
                                                                             │         │        re-checks signatures and hashes itself
                                                                             │         │        ─► spare slot ─► health gate ─► next step
```

**Why our own signatures and not a new tool.** The core already verifies P-256 signatures made in the key store for three kinds of signed input: revocation lists (A-6), aerodrome bundles (R-2, `crates/aero-import`) and node configuration (OP-1, `crates/node-mode`). A release manifest is a fourth. The TUF ideas that matter offline are cheap to add on top: an **offline root** that names the release keys, a **threshold** of signers, **version numbers that never go down** (rollback attack), an **expiry** (freeze attack) and **hashes of every file in the signed manifest** (mix-and-match attack). TUF's own specification says every key except the timestamp and mirror keys should be kept offline; in an air gap we simply have no online roles at all.

## 1. Findings

### 1.1 Signing and verifying offline: options compared

| Option | Works offline at the site? | Free for a private repo? | New dependency? | Verdict |
|---|---|---|---|---|
| **Own P-256 signatures in the key store, TUF-style manifest** | Yes: the node holds the release public keys and the root | Yes | None: `p256`, `sha2` and the key store are already used | **Recommended** |
| A TUF library (e.g. `tough`) | Yes, with long expiries | Yes | Yes (R-6 review) | Not now. Our manifest is one file with one role that signs; a full TUF repository adds roles (timestamp, snapshot) that exist to fight online attacks we do not have |
| **Sigstore cosign, keyless** | Verifying: yes, with `--trusted-root` and a carried-in `trusted_root.json` that must be re-exported as Sigstore rotates its keys | Yes | A tool outside, a trust root inside | Not chosen: signing needs the public Fulcio and Rekor services and an identity provider at signing time; a stale trust root fails newer signatures |
| **GitHub artifact attestations** (Sigstore-based provenance) | Verifying offline is documented | **No**: on Free, Pro and Team plans they are only for public repositories; private repositories need GitHub Enterprise Cloud | — | Not chosen (budget rule) |
| in-toto layouts (who did each step) | Yes | Yes | Yes | Later, if a customer asks for step-by-step supply-chain evidence. The manifest already records commit, builder and both build hashes |

### 1.2 What the frameworks ask for, and where NAD meets it

| Source | What it asks | How NAD meets it |
|---|---|---|
| NIST SP 800-218 SSDF v1.1, **PS.1** | Protect all forms of code from unauthorised access and tampering | Private repo, branch protection and signed commits (blueprint 1); vendored sources archived with each release |
| SSDF **PS.2** | Provide a mechanism for verifying software release integrity | Signed manifest with a SHA-256 per artefact, verified at import **and** by every node |
| SSDF **PS.3** | Archive and protect each software release | Each bundle (with vendored sources) kept outside and in the core's mirror; the previous release kept on every node's spare slot |
| SLSA v1.0 **Build L1 / L2** | Provenance exists (L1); a hosted build platform generates and signs it (L2) | L1 now: the manifest is the provenance. L2-like: GitHub-hosted runner builds; our release officers sign, not the platform. L3 (hardened, isolated builder) is out of reach on the free tier and not proposed |
| **Reproducible builds** | Anyone can recreate bit-by-bit identical copies of all specified artefacts from the same source, environment and instructions | Two independent builds of the tag must give the same SHA-256 before anything is signed (Q8). Rust needs a fixed toolchain, `--locked`, vendored sources and path remapping for this |
| **TUF** | Offline root; thresholds; reject lower versions; reject expired metadata; hashes in signed metadata | Root key offline at the key ceremony (ADR-008); 2-of-3 release keys; `version` and `floor`; `expires`; hashes in the manifest |
| **Canarying** (Google SRE workbook) | Small first stage, compare canary with control, one canary at a time, roll back or escalate when they diverge | Training first, then one canary site; health compared with the site's own last 24 h and with the other sites; one site pair at a time |

### 1.3 What already exists and is reused

| Built | Reused for |
|---|---|
| `crates/aero-import` (R-2, FR-1.4): sealed bundle, two-person import with card proofs and a single-use challenge, refuse older, WIRE-2 resend until each edge confirms | Release import at the core and delivery to each edge, same code shape (`nadrel1.<hex manifest>.<hex sig>…`) |
| `crates/node-mode` (OP-1, ADR-013): signed configuration, fail closed if missing or bad | A release never changes a node's mode. The manifest names the configuration schema it needs; a node whose signed configuration does not fit refuses the release before installing |
| `crates/standby` and `services/edge/src/cluster.rs` (N-7, ADR-010): signed heartbeats, replication by input, takeover in ≤ 150 ms | The planned handover (RL-4) and the safety net when a new primary fails |
| N-8 (ADR-010 items 9–13): fence first, controlled return, snapshot as frame 1 | A host coming back on the new release joins as standby by the controlled-return path; a failed new primary is fenced before the old one takes over |
| `crates/containment` (A-10): `BinaryAllowlist`, "unauthorised binary" trigger | The allowlist comes from the signed manifest, so the new binary is allowed and nothing else is |
| `crates/posture` (E-6): PCR baseline for attestation | A release that changes boot measurements ships the new baseline in the manifest; otherwise the updated host fails attestation and the site fails over |
| `crates/rehome` (RH-1, RH-2, ADR-018): ranked neighbours, 750-track capacity | A site whose neighbours are updating, unhealthy or full does not start an update |
| `crates/cert-renewal` (HZ-2, ADR-019): early warnings, backoff, never loosen | Release keys and manifests get the same warning ladder before they expire. A host whose certificate is in its WARNING window is not updated (a restart must not be the thing that locks it out) |
| `crates/revocation` (A-6, ADR-006) | A host rejoins only with a valid revocation list, as after islanding |
| ADR-016 / ADR-017 (core state, failover with the picture live) | The core rolling update moves the Raft leader away first, because losing the leader without warning pauses writes 4–9 s |

## 2. Update order at one site (primary and standby never together)

A site has host A (primary) and host B (standby). **The rule:** a host may start an update only when its partner is serving as primary or as a caught-up standby, attested, on a release that has already passed its gates at this site. The site enforces this itself, not only the orchestrator, so a bad or lost orchestrator cannot break it.

```text
 step  host A                       host B                        site can survive...
 ────  ───────────────────────────  ────────────────────────────  ─────────────────────────────────────
  0    primary  v1                  standby v1 (caught up)        loss of either host (N-7)
  1    primary  v1                  install v2 in spare slot,     loss of A? NO local cover: RH-1 re-homes
                                    restart, readmit_check,         to a neighbour (so neighbours are never
                                    join_as_standby (snapshot)      updated at the same time, and must have room)
  2    primary  v1                  standby v2: GATE 1            loss of either host
                                    (attested, caught up, no
                                     replication gap, soak)
  3    PLANNED HANDOVER: A stops taking input, sends a signed "released" heartbeat with its last frame count;
       B catches up, claims the VIP; A is deposed (N-7). No "released" in time ─► B does not claim; A stays primary
  4    standby v1 (rejoins)         primary v2: GATE 2 (soak      loss of B ─► A (v1) takes over, B fenced (N-8)
                                    as primary, tracks, latency)
  5    install v2 in spare slot,    primary v2                    loss of B? NO local cover: RH-1, as step 1
       readmit_check, join as
       standby
  6    standby v2: GATE 3           primary v2                    loss of either host
       site DONE ─► next site pair
```

- **Why the standby goes first.** The primary stays on the proven release until the new one has run as a standby on real input (step 2). The old primary is touched only after the new release has carried the site alone (step 4). So at every moment one host runs a release this site has already proven.
- **Why a planned handover and not a kill.** N-7's takeover after missed heartbeats works, but it counts as a failure (Warning, fence, P1). A planned handover is the same catch-up and VIP claim, started by a signed "released" heartbeat instead of three missed ones. B never claims without either that signed release or N-8's fence: two primaries stay impossible.
- **Both directions of mixed versions.** In step 2 a v2 standby replays a v1 primary's frames; in step 4 a v1 standby replays a v2 primary's. The replication frame format must therefore be readable both ways between neighbouring releases. A release that changes it ships in two steps (Q6).
- **Steps 1 and 5 are the only windows without local cover.** That is why: the update starts only when both neighbours in the signed list are healthy and have room (RH-2, 750 tracks); no neighbour is updating; no P1 is open at the site; the site is not islanded.

## 3. Order across sites

```text
 stage 0  TRAINING environment (training core + training edges; never connects to operational, ADR-013)
          full rollout there first; soak 24 h
 stage 1  operational CORE: rolling, one server at a time (section 4)
 stage 2  CANARY: one operational site pair, chosen with the most neighbour cover; soak 24 h
 stage 3  remaining sites, ONE SITE PAIR AT A TIME, never a site together with its ranked neighbours
          ─► any failure anywhere: HALT everything, roll back the failed node, P1
```

The core goes before the edges so that a newer core always talks to edges on the same or the previous release, never the reverse. Each gate compares the node with **itself** before the update (its last 24 h) and with **the other sites** (the "control", as canarying does), not only with fixed limits.

**Health gate (each step).** All must hold for the whole soak (proposed: 10 min as standby, 30 min as primary, Q4):

| Check | From | Fails when |
|---|---|---|
| Starts and stays up | node health (`system.health.v2`) | crash or restart during the soak |
| Attestation and allowlist | E-6 posture, A-10 containment | PCR or binary not in the signed manifest |
| Replication | N-7 | gap, stall or frame refused |
| Tracks and latency | node health, N-9 measures | p99 latency or drops worse than limits (ADR-011) or than its own last 24 h |
| Alarms | C-3 alert path | any new Warning or Critical at the site |
| Security | `security.audit.v1` | any new DENY or QUARANTINE caused by the node |

## 4. The core (three sites, ADR-016)

One server at a time: ask the Raft leader to step down if it is the one being updated, wait for a new leader, update the server, wait until it is current on every stream, then the next. Never two at once, so writes keep their quorum (ADR-016) and the operator's screen stays live (ADR-017). The secondary region's server goes first, the primary region's last. A server that fails its gate is rolled back before any other is touched.

## 5. Failure and rollback cases

| # | What goes wrong | What happens | Site service |
|---|---|---|---|
| F1 | Bundle unsigned, one signature short, altered artefact, older than held, below the floor, expired, or imported by one person | Import refused, audited (DENY), nothing changes | Unaffected |
| F2 | A node's download does not match the manifest hash | That node refuses it; rollout halts; P1 | Unaffected |
| F3 | Updated **standby** fails its gate (won't start, attestation or allowlist fails, replication gap, crash) | Halt. B restarts into its previous slot, rejoins as standby (controlled return). A never touched | Primary never stopped |
| F4 | Planned handover not completed (no signed "released", VIP claim fails) | B does not claim; A stays primary; halt; B rolled back | No break |
| F5 | **New primary** fails during its soak | N-7 takeover to A (still the old release) after the fence (N-8); B rolled back; halt; P1 | ≤ 150 ms, same track IDs (ADR-010) |
| F6 | Old primary, now updated, fails as standby (step 6) | Rolled back to its previous slot; site runs v2 primary + v1 standby (allowed, one release apart); halt | No break |
| F7 | A host fails for an unrelated reason in steps 1 or 5 (one host down for update) | Dual loss: RH-1 re-homes to the neighbour within 2 s, or NO COVERAGE (CORE-6). Updating host rolled back and returned at once | Re-homed, as today |
| F8 | **Common-mode bad release** found at a later site (TC-G-02) | Halt. A release officer signs a **withdrawal** naming the version; sites already on it roll back one pair at a time, same order (standby first) | No break per site |
| F9 | Orchestrator or core lost mid-rollout | A node never starts a step by itself. The step under way finishes its gate or rolls back on its own timer; nothing further starts | As F3–F6 |
| F10 | Site islanded mid-rollout | Same as F9 at that site; an islanded site never starts an update | Unaffected |
| F11 | Rollback target is below the floor (the release fixed a security hole) | Rollback refused, P1; the site stays on the new release and a person decides. Such a release is marked "no rollback" and needs Product Owner approval to roll out (Q7) | Unaffected |
| F12 | Release keys or manifest near expiry | ADR-019 ladder: ADVISORY 21 d, CAUTION 14 d, WARNING 7 d. An expired manifest blocks **new installs only**; running software is never stopped (seeing never stops) | Unaffected |

**Rollback is local and needs nothing from outside.** The previous slot is still on disk and was verified when it was installed; it is verified again before it starts. Rollback never fetches anything from the core and never relaxes a check.

**Rollback is not a rollback attack.** TUF refuses older metadata to stop an attacker replaying an old, vulnerable release. Ours does the same at import (`version` must go up). Operational rollback is different: only to the `rollback_to` release named in the signed manifest, and never below `floor`.

## 6. Proposed stories (Feature 6 — Release & Deployment, #388)

Points are Dev + Test on the Fibonacci scale. Every story: synthetic data only, free tier only, fail closed, every refusal audited in `security.audit.v1`. **AI governance:** G-1 … G-6 apply (G-2 R-2 for the signing and handover paths, R-3, R-6).

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **RL-1** | **Release build and signed manifest:** `schemas/release.manifest.v1.json`; CI release build from vendored sources with `--locked`; a second independent build must match bit for bit; manifest signed 2-of-3 in the key store | 1 · TC-G-02 (setup) | 5 + 3 = **8** | **Q1, Q2, Q8** |
| **RL-2** | **Two-person release import at the core:** reuse the R-2 import; check root, threshold, hashes, version, floor, expiry; keep in the core's mirror; edges confirm receipt (WIRE-2 pattern) | 1, FR-1.4 | 3 + 2 = **5** | RL-1, R-2 (done) · **Q3** |
| **RL-3** | **A/B install and verify on each node:** node re-checks signatures and hashes, installs to the spare slot, takes allowlist and PCR baseline from the manifest, rolls back by restarting into the previous slot | 1, 4.4 | 5 + 3 = **8** | RL-2, A-10, E-6 (done) |
| **RL-4** | **Planned handover at a site pair:** signed "released" heartbeat, catch-up, VIP claim, no failure alarm; a host refuses to start an update unless its partner is serving and attested | 4.2 · TC-4.2 (extended) | 5 + 3 = **8** | N-7, N-8 · **Q6** |
| **RL-5** | **Staged rollout with health gates, halt and automatic rollback:** training → core → canary → one site pair at a time, never with neighbours; gates; halt on first failure; withdrawal notice; **TC-G-02 automated** | 1 · **TC-G-02** | 5 + 3 = **8** | RL-3, RL-4, RL-6, RH-2 · **Q4, Q5** |
| **RL-6** | **Core rolling update:** one server at a time, leader stepped down first, next only when current; picture stays live | 4.3 · TC-4.3 (extended) | 3 + 2 = **5** | RL-3, CORE-3 |
| **RL-7** | **Release keys: ceremony, rotation, expiry:** offline root at the ADR-008 ceremony, root-signed key list, rotation, ADR-019 warning ladder for keys and manifests | 1, FR-3.2 | 2 + 1 = **3** | RL-1, HZ-2 · **Q7** |
| | **Total** | | **45** | |

```text
 RL-1 (build + manifest) ──► RL-2 (import) ──► RL-3 (A/B install) ──┬──► RL-4 (planned handover) ──┐
                         └──► RL-7 (keys)                            └──► RL-6 (core rolling) ───────┴──► RL-5 (staged rollout, TC-G-02)
```

### Acceptance criteria

**RL-1 Release build and signed manifest**
- [ ] `release.manifest.v1` (blueprint section 1 extended in the Google Doc first): version, floor, rollback_to, commit, expires, artefacts with size and SHA-256, binary allowlist, PCR baseline, replication frame version, schemas
- [ ] Release build uses only vendored sources and `--locked`; the vendored archive is part of the bundle
- [ ] Two independent builds of the same tag give identical SHA-256 for every artefact
- [ ] Manifest needs 2 of 3 release signatures from different people; signing happens in the key store, outside the gap
- [ ] Failure: builds that differ by one byte stop the release, naming the artefact
- [ ] Failure: a manifest with one signature, two signatures from the same key, or a key not in the root-signed list is refused by the verifier
- [ ] Synthetic test keys in a throwaway token only

**RL-2 Two-person release import**
- [ ] Release officer card plus supervisor co-sign over this bundle and a single-use challenge, as R-2
- [ ] Every check from F1, each refusal audited with its reason; nothing changes on refusal
- [ ] Accepted bundle held in the core's mirror and offered to edges until each confirms (WIRE-2)
- [ ] Failure: an artefact swapped after signing, an older version, below the floor, or expired is refused
- [ ] Failure: the same person on both cards is refused

**RL-3 A/B install and verify on each node**
- [ ] Each node re-checks the manifest and every hash itself; installs only into the spare slot
- [ ] The allowlist (A-10) and PCR baseline (E-6) in force come from the signed manifest, nowhere else
- [ ] Rollback restarts into the previous slot after re-checking it; needs nothing from the core
- [ ] Failure: a corrupted spare slot is refused at start and the node stays on (or returns to) the previous slot
- [ ] Failure: a binary not in the manifest triggers containment as today (planted)
- [ ] Failure: rollback below the floor is refused with a P1

**RL-4 Planned handover**
- [ ] Standby takes over on a signed "released" heartbeat with no Warning, no fence and the same track IDs; gap within the 4.2 limit (150 ms) on a release build
- [ ] A v1 standby follows a v2 primary and a v2 standby follows a v1 primary (frames readable both ways)
- [ ] A host refuses to start an update unless its partner is primary or caught-up standby, attested (tested from both sides)
- [ ] Failure: no "released" heartbeat in time ─► no claim, old primary keeps the site
- [ ] Failure: a forged or replayed "released" heartbeat is refused and audited, as N-7
- [ ] Failure: a new primary that fails is replaced by the old one with the N-8 fence first

**RL-5 Staged rollout (TC-G-02)**
- [ ] Order: training, core, canary site, then one site pair at a time; never a site with its ranked neighbours; never a site whose neighbours lack room (RH-2) or with an open P1
- [ ] Each step waits for its health gate for the full soak (time-compressed in the harness, as ADR-011)
- [ ] **TC-G-02:** a deliberately faulty synthetic release is pushed; the rollout halts after the first failed node, that node rolls back automatically, no standby is updated together with its primary, and the harness checks every host's version at every step
- [ ] Resume needs a release manager plus a supervisor co-sign, audited
- [ ] Failure: a withdrawal notice rolls back every site already on the release, one pair at a time, standby first
- [ ] Failure: orchestrator killed mid-step ─► the step finishes or rolls back alone; nothing new starts
- [ ] Failure: a site islanded mid-rollout does not start a step

**RL-6 Core rolling update**
- [ ] One core server at a time; the leader steps down first; the next waits until every stream is current
- [ ] The operator's picture stays live throughout (ADR-017's measure); no acknowledged write lost (TC-4.3-02 holds)
- [ ] Failure: a server that fails its gate is rolled back before any other is touched; two servers never down together (tested by trying)

**RL-7 Release keys**
- [ ] Root key generated and kept offline at the ADR-008 ceremony; root signs the list of release keys
- [ ] Rotating a release key needs a new root-signed list; nodes accept the new list only if its version goes up by one
- [ ] Release key and manifest expiry warnings on the ADR-019 ladder (21 / 14 / 7 days)
- [ ] Failure: a key list not signed by the root, or skipping a version, is refused
- [ ] Failure: an expired manifest blocks new installs only; running software keeps running

## 7. Questions for the Product Owner

Each question gives a recommendation. "Approve as recommended" answers them all.

| # | Question | Recommendation |
|---|---|---|
| **Q1** | How are releases signed: our own key-store signatures, Sigstore cosign, or GitHub artifact attestations? | **Our own P-256 signatures in the key store, TUF-style manifest.** Free, no new dependency, nothing online at signing or verifying. Attestations need GitHub Enterprise Cloud for a private repo; Sigstore keyless needs public services when signing |
| **Q2** | How many people sign a release? | **2 of 3 release officers, different people**, plus the two-person import at the core. Matches "control needs two people" |
| **Q3** | How does the bundle cross the gap? | **Write-once media** (e.g. DVD-R or BD-R), re-hashed and logged at a check-in kiosk, chain of custody recorded. A one-way data diode is the stronger option but costs money; park it until a customer asks |
| **Q4** | Soak times? | **10 min as standby, 30 min as primary per host; 24 h for the training environment and for the canary site.** Time-compressed in the harness, as ADR-011 |
| **Q5** | On a failure, is rollback automatic, and who resumes? | **Halt and rollback of the failed node are automatic** (going back to the proven release is the safe direction). **Resuming needs a release manager plus a supervisor co-sign.** Starting a wave needs the same two people |
| **Q6** | How far apart may releases be at one site? | **One release apart only.** A release that changes the replication frames or a message schema ships in two steps: first read both, then write the new one |
| **Q7** | May a release forbid rollback (a security fix that raises the floor)? | **Yes, but only with your approval** for that release. The site then stays on the new release if it fails, with a P1, and a person decides |
| **Q8** | Is a reproducible build a hard gate? | **Yes.** Two independent builds must match bit for bit before anyone signs. If Rust cannot reach that on the free runners, RL-1 reports which artefact differs and we decide then |
| **Q9** | A software bill of materials (SBOM)? | **For now, `Cargo.lock` plus the vendored-source archive in every bundle.** A CycloneDX or SPDX file needs a new tool (R-6); add it when a customer asks |
| **Q10** | Does a host updated in a planned step rejoin as standby without a person? | **Yes, inside an approved wave:** it was not fenced and passes the same attestation as N-8's controlled return. A host fenced after a failure still needs a person, as N-8 |

## 8. Backlog health if approved

| | Points |
|---|---|
| RL-1 … RL-7 (Feature 6) | 45 |

About one sprint at the planning average (43.4). It splits cleanly: **getting a release in safely** (RL-1, RL-2, RL-3, RL-7: 24) first, then **rolling it out** (RL-4, RL-6, RL-5: 21). RL-5 carries TC-G-02.

## Not in this spike

- No code, no CI change, no new key. Release keys and the root key are made at a key ceremony (ADR-008), not in a story's test run.
- Real BMC/IPMI, real removable-media kiosks and a real data diode are deployment items.
- SLSA Build L3 (hardened, isolated builders) is not reachable on the free tier and is not proposed.

## Sources

Public sources only, read on 2026-12-03.

**Signing, supply chain and provenance**
- [The Update Framework specification, v1.0.37](https://theupdateframework.github.io/specification/latest/): roles (root, targets, snapshot, timestamp), thresholds, rollback, freeze and mix-and-match attacks, offline keys, root rotation
- [in-toto: what it is](https://in-toto.io/docs/what-is-in-toto/): which steps were done, by whom, in what order
- [Chainguard: verifying cosign signatures in air-gapped environments](https://www.chainguard.dev/docs/open-source/sigstore/cosign/verifying-in-air-gapped-environments): `--trusted-root` with a carried-in `trusted_root.json`, re-exported as Sigstore rotates keys
- [GitHub Docs: using artifact attestations](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) and [use artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations): private repositories need GitHub Enterprise Cloud
- [SLSA v1.0 security levels](https://slsa.dev/spec/v1.0/levels): Build L1, L2, L3
- [Reproducible Builds: definition](https://reproducible-builds.org/docs/definition/)
- [Cargo: `cargo vendor`](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html): vendored sources, `--locked`, `--offline`, `--frozen`

**Secure development**
- [NIST SP 800-218, SSDF version 1.1 (February 2022)](https://csrc.nist.gov/pubs/sp/800/218/final); practices PS.1, PS.2, PS.3 as mapped in the [NCCoE DevSecOps SSDF mapping](https://pages.nist.gov/nccoe-devsecops/example-implementation-1-2/mapping-ssdf.html). A public draft of SSDF version 1.2 exists ([SP 800-218 Rev. 1 draft](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd)); this spike uses the final v1.1

**Staged rollout**
- [Google SRE workbook: canarying releases](https://sre.google/workbook/canarying-releases/): small first stage, canary against control, one canary at a time, roll back or escalate

**In this repository**
- Architecture.MD sections 1, 4.2, 4.3, 4.4, 4.5; ADR-005, ADR-008, ADR-010, ADR-011, ADR-013, ADR-016, ADR-017, ADR-018, ADR-019; `crates/aero-import`, `crates/node-mode`, `crates/standby`, `crates/containment`, `crates/posture`, `crates/rehome`, `crates/cert-renewal`; TC-G-02 in `test-harness/catalog/test_catalog.yaml`
