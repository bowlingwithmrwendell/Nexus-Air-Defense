# ADR-006: How long the CA's revocation list stays valid

**Story:** A-7c (#170) · **Status:** ACCEPTED, Nov 25, 2026, Product Owner · **Date:** Nov 25, 2026
**Depends on:** A-5a (two-person co-sign checks cards against the CA's list), A-1c (the CA is set up from code) · **Rules applied:** strict access by default · an edge works for up to 72 hours cut off (Architecture 4.1) · any change that would weaken an access rule goes to the Product Owner first

## The problem

While an edge is cut off, control needs the operator's card and an on-site supervisor's card (A-5a). The edge checks both cards against the CA root and the CA's **revocation list** (an X.509 CRL), as the core last sent them. Once that list passes its `next_update`, the edge refuses every card: `REVOCATION_LIST_STALE`, fail closed.

FreeIPA's CA issues a new list every 4 hours by default, and each list is valid only until the next one is due. So in the field an edge cut off for more than about 4 hours would refuse every co-sign, even though it is built to run for 72 hours.

## Options considered (Product Owner, Nov 25)

| Option | Edge check | Co-sign during a long isolation | Decision |
|---|---|---|---|
| **A. 78-hour lists at the CA** | Unchanged | Works up to 78 h after the list was issued, then refused | **Chosen** |
| B. Keep it strict | Unchanged | Stops when the list expires (about 4 h) | Not chosen: long isolations lose all control |
| C. Grace window at the edge | **Changed**: accepts a list that was fresh at the cut | Works up to 72 h after the cut | Not chosen: loosens the edge's check |

## Decision

1. **The CA issues each revocation list valid for 78 hours** (72 h of isolation plus a 6 h margin for clock drift and a list issued just before the cut). It still **issues a new list every hour**, so a connected edge always holds a recent one.
2. **The edge's check does not change.** A list past its `next_update` is refused, and co-sign is `DENY`.
3. **The core checks before it sends a list to its edges** (`TrustStore::list_covers_isolation`). A list that would not last a full 72 hours raises a caution at the core. It is never a reason to accept anything at the edge. *Status, Nov 25:* the check exists and is tested. The core doesn't forward CA lists over the bus yet, so until a later story wires it in, A-1c's deploy runs this check.

## What it means for security

- **While cut off:** the edge cannot hear about new revocations, whatever the list's validity. A longer validity hides nothing the edge could have known. A-7a already handles the rest: on reconnect, a list signed after the cut comes first, and actions by anyone revoked while isolated are flagged with a P1.
- **While connected:** co-sign is refused (`EDGE_CONNECTED`), so the list's validity doesn't affect it. Revocations still reach edges at once (A-6).

## Where it is set

| Place | Setting |
|---|---|
| Code constants | `nexus_signin::ISOLATION_COVER` (72 h), `CA_LIST_MARGIN` (6 h), `CA_LIST_VALIDITY` (78 h) |
| Test CA (`nexus-test-pki`) | `CRL_VALIDITY_HOURS = 78`. Test cards last 7 days and the test CA 30 days, so tests can run a full isolation |
| FreeIPA CA (A-1c, #127) | In the CA's `CS.cfg`: `ca.crl.MasterCRL.autoUpdateInterval=60` (a new list every hour) and `ca.crl.MasterCRL.nextUpdateGracePeriod=4620` (77 h more, so `next_update` is 78 h after issue). A-1c's deploy must check the CRL it produces with `list_covers_isolation` |

## Proof

`crates/edge-access/tests/crl_72h.rs` uses an injected clock to check co-sign at 1 h, at 71 h, and 10 s before the list expires (all allowed), then 10 s after it expires (refused with `REVOCATION_LIST_STALE`). It also checks that a 4-hour or 71-hour list is caught by the core's check.
