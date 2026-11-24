# Sprint 1 — Review and Retrospective

**Sprint:** 1 (Secure Operator Access: card sign-in) · **Dates:** Nov 17 – Nov 30, 2026 (closed early, Nov 22; all committed work Done) · **Status:** CLOSED
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery

> **Dates corrected at close (Product Owner, Nov 22):** the board's Sprint field (Nov 17 – Nov 30) is the record. `sprint-0.md` and the board-history log had said Nov 18 – Dec 1 and now say so with a correction note. Sprint 2 is Dec 1 – Dec 14.

## Sprint goal

Operators sign in with a hardware card and get tokens that last 15 minutes or less. This sprint is also the first to apply AI governance (Feature 5), as a deliberate course correction on an active project.

**Result: met at the command core.** An operator's card is checked against the CA root and must prove it holds its private key. The device's posture is checked by a TPM quote. The token is signed inside the key store, lasts at most 15 minutes, and is re-checked, posture included, on every use. Still to come, as planned: the edge verifying these tokens over NATS (E-3 / A-6) and the Keycloak + FreeIPA hookup (A-1b, #48).

**MVP increment:** a working, tested core sign-in. Card, key store and TPM run as free software stand-ins (test CA, SoftHSM2, swtpm). The same code later runs on PIV cards, a YubiHSM 2 and a real TPM 2.0 (ADR-003).

## Review: what was delivered

| Story | What it delivered | Points | PR |
|---|---|---|---|
| G-1 (#52) | AI use policy; an AI use section in every PR; `approved` / `changes-requested` label | 3 | #69, #73 |
| G-2 (#53) | AI risk register R-1 … R-7 with mitigations | 2 | #68 |
| E-1 (#58) | Throwaway test CA, operator and supervisor cards, expired / wrong-issuer / revoked cards and a revocation list, all generated fresh each test run. A production build refuses every certificate the test CA issues | 3 | #90 |
| E-2 (#59) | Signing keys live in a PKCS#11 key store (SoftHSM2 in CI), never in a file. A wrong PIN is refused and logged; a key store that is down fails closed | 5 | #91 |
| E-6 (#60) | Device posture: TPM quote with a fresh nonce, checked against a known-good PCR baseline. Replayed, stale or unreachable means refused and logged | 5 | #92 |
| **A-1a (#24)** | **Card sign-in at the core:** card checked against the CA root plus proof it holds the key; posture check; token of 15 minutes or less signed in the key store; posture re-checked on every use. Refused sign-in = `DENY`, refused token use = `QUARANTINE` | 8 | #94 |

Also merged during the sprint: #49 (board-history snapshots for Sprint 0, closing Sprint 0's records).

### How it fits together

```
 operator + card + device ──► A-1a sign-in at the core
                                ├─ card cert vs CA root ........ E-1 test CA (production refuses it)
                                ├─ device posture (TPM quote) .. E-6 swtpm now, TPM 2.0 later
                                └─ token ≤ 15 min, signed ...... E-2 SoftHSM2 now, YubiHSM later
 every request ──────────────► token re-checked + posture again → ALLOW / QUARANTINE, audited
```

### Measures

| Measure | Value |
|---|---|
| Points committed | 26 (A-1a 8, E-1 3, E-2 5, E-6 5, G-1 3, G-2 2) |
| **Points completed (velocity)** | **26** (Sprint 0: 36) |

> **Restated Nov 24 (Sprint 3 Review):** on the full Dev + Test basis used from Sprint 2 on, Sprint 1 is **31** points. A-1a's estimate is Dev 8 + Test 5 = 13, and it was counted here at its Dev figure, 8. The 26 above is kept as recorded.
| Stories completed | 6 of 6 |
| Task sub-issues closed | 16 (#74–#89) |
| Pull requests merged for sprint stories | 7 (#68, #69, #73, #90, #91, #92, #94), each with both CI checks green at merge |
| Rust tests in the workspace at close | 85 (plus 26 in the production-setting run) |
| Security issues caught before merge | 2: a wrong-PIN bypass in the first draft of E-2; a vulnerable `crypto-bigint` pulled in by p256 0.13 (RUSTSEC-2026-0387) |
| Direct commits to `main` | 0 (every commit since Nov 17 arrived through a merged PR) |
| Money spent | $0 (SoftHSM2, swtpm, tpm2-tools, GitHub Free) |
| Access rules loosened | 0 |

### Not started (stays in the backlog)

| Item | Points | Why |
|---|---|---|
| A-1b Card sign-in through Keycloak + FreeIPA (#48) | 8 *(corrected Nov 23: first written as 5, from the Sprint 0 plan; the issue was re-estimated to 8 on Nov 17)* | Not in Sprint 1 scope (spike first) |
| SP-1 Spike: US aerodrome reference data (#93) | 2 (proposed) | Gap in the blueprint, found Nov 22; added to the backlog, not to this sprint |

## Retrospective

*Draft observations from the sprint record — Product Owner to edit or add.*

### What went well

- All six stories finished, one PR per story, each with green CI and a completed AI use section.
- The three foundation stories (E-1, E-2, E-6) were built in parallel and then combined in A-1a, which re-used all three with no rework.
- Tests found real problems before they reached `main`. In E-2's first draft, a wrong PIN could ride on another session's PKCS#11 login: found by the wrong-PIN test, fixed, and pinned with a regression test. `cargo audit` blocked a dependency with a known advisory, so a safer version was used and no waiver was needed.
- Tests were tested: three checks in A-1a (revocation, posture on every use, expiry) were deliberately broken one at a time, and the tests caught each one.
- Fail closed everywhere: key store down, posture source down, stale revocation list and unknown device all mean "refused and logged", never "allowed".
- AI governance worked as designed from day one: every PR named the human reviewer and the risks touched, and the CI PIN secret was never shown to the AI tool.

### What to improve

| Observation | Effect | Fixed / action |
|---|---|---|
| Three PRs built in parallel all edited the same shared files (`Cargo.toml`, `Cargo.lock`, `rust-ci.yml`, `docs/repo-layout.md`) | After each merge the next PR showed conflicts; one extra merge commit each (#91, #92) | Action: state the merge order when parallel PRs are opened, or build them in sequence |
| GitHub does not let a PR's author approve it, and these PRs are opened under the Product Owner's account | "Submit review → Approve" is greyed out | Working as designed: the `approved` label is the approval record (G-1). G-3 (#54, named human approver) can decide whether to change this |
| Story PRs closed the stories but not their task sub-issues | 12 tasks (#74–#85) stayed open after their stories were Done | Fixed Nov 22: closed with a note linking each PR. From A-1a on, PRs list every task in their "Closes" line (#86–#89 closed automatically) |
| A `#` in a YAML step name starts a comment | CI step names were cut short (cosmetic) | Fixed in #90 |
| Workspace tests turn on the test-CA switch, because A-1a's tests need test cards | E-1's "production refuses test certificates" tests would silently stop running | Fixed in #94: a CI step tests E-1's crates on their own, with the switch off |
| TC-4.4-02 waits out the full 15-minute token life; the services harness cannot fast-forward time | Shows "unsupported" against the real services | Proven by Rust tests with an injected clock. Action: consider a test-clock capability for the services harness |
| Parent items lag their children: Sub-feature 1.1 (#15) and Feature 5 (#51) still show Backlog with Sprint 1 stories Done | Hierarchy view reads wrong (same issue as Sprint 0) | Action: Product Owner to move both to In Development; decide on automating parent status |
| The nightly audit re-raised the deliberate F-7 test commit once (#50) | One false alarm | Closed with an explanation; expected with a 26-hour look-back |
| Browser automation (Claude in Chrome) dropped calls at times | Retries and slower board updates | Worked around with retries and duplicate-safe checks; no wrong changes made |
| Blueprint has no airport / airfield reference data | Gap found mid-sprint | SP-1 spike (#93) in the backlog |

### Actions for Sprint 2

1. ~~Confirm the Sprint 1 dates~~ Done at close: Nov 17 – Nov 30 (board).
2. ~~Move Sub-feature 1.1 (#15) and Feature 5 (#51) to In Development~~ Done at close. Still open: decide on automating parent status.
3. When parallel PRs touch shared files, state the merge order up front.
4. Keep listing task sub-issues in every PR's "Closes" line.
5. Capture the board at every milestone (`docs/board-history/`). Done for this close.

## Sprint 2 (proposed, for Sprint Planning)

**Dates:** Dec 1 – Dec 14, 2026 · **Proposed goal (Product Owner to set):** the edge honours core sign-in. Core tokens are checked at the edge over an mTLS message bus, and revocations reach a connected edge ahead of telemetry.

| Candidate | Why now | Status |
|---|---|---|
| E-3 NATS + JetStream dev setup with mTLS (spike) (#62) | Needed before the edge can verify core tokens or receive revocations | Backlog |
| A-6 Revocation push ahead of telemetry; rejected within 1 s (#28) | Builds directly on E-1's revocation list and A-1a's token checks | Backlog |
| E-4 Edge reports ISOLATED within 100 ms of losing the core (#61) | Needed by A-3 (read-only on islanding) | Backlog |
| E-5 ADR-004: where the WORM security log is stored (#63) | Needed by A-9; every story now emits `security.audit.v1` events with nowhere permanent to go | Backlog |
| A-1b Card sign-in through Keycloak + FreeIPA (#48) | Spike first (ADR-003 "to confirm" list) | Backlog |
| SP-1 Aerodrome reference data spike (#93) | Answers where airport codes are needed before any build | Backlog |

Points, final scope and the goal are set by the Product Owner at Sprint Planning. Tasks (sub-issues) are created at Sprint Planning only for the stories pulled in.

## Board at close

See `docs/board-history/2026-11-22-sprint1-complete/` (images). At close, after the two parent cards moved: Ready 0 · In Dev 5 · Test 0 · Review 0 · Done 38 · Backlog 24 (counts only; see the board-history log).
