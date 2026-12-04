# ADR-020 — Roles and site scope: one default-deny rule for people and services

**Story:** A-11 (#379) · **Status:** Proposed (built; for Product Owner review) · **Date:** 2026-12-03
**Blueprint:** FR-3.1 (RBAC and ABAC across operators, engineers and automated services) · **Builds on:** ADR-003 (card sign-in), A-3 (edge sessions), A-5a (isolated co-sign), A-9 (WORM log) · **Decided:** Q4 (2026-12-02)
**Tests:** `crates/security/src/authz.rs`, `crates/signin/tests/roles.rs`, `crates/edge-access/tests/roles.rs`, `test-harness/tests/test_a11_roles_services.py`
**Rules applied:** strict access by default · fail closed · every refusal audited

## The problem

Until A-11, only operators and supervisors could sign in, and an edge let any signed-in session take any control action. There was no engineer, no automated-service identity and no idea of which site a person belongs to. FR-3.1 asks for role- and attribute-based access across all three kinds of identity.

## Decision

```text
 card / service certificate (CA-signed)        core token (A-1a, signed in the key store)      edge (A-3)
   CN  = principal                    ──────►    sub                              ──────►    control(session, action)
   OU  = role   (exactly one)                    role                                          1. session rules (A-3, A-5a, A-9b)
   L   = site   (at most one)                    site   (only if the card has one)             2. authz::authorize(identity, action, edge site)
                                                                                               ALLOW or DENY + security.audit.v1
```

1. **Role is the certificate's one OU; site is its one locality (`L`).** Both come only from a certificate the CA signed (and, at the edge, from the token the core signed from it). Two OUs or two `L`s is refused as `CARD_CERT_ATTRIBUTE_AMBIGUOUS`; a malformed site as `CARD_CERT_SITE_INVALID`. Site names are 1–64 of `A–Z a–z 0–9 - _`, compared exactly (`EDGE-US-SW-04`).
2. **One rule, `nexus_security::authz::authorize`, default deny.** An action is allowed only if the role holds it **and** the identity's site equals the site where it takes effect. Unknown action, unknown role, no site on either side, or another site: refused, each with its own indicator.
3. **Services are known by name, not by role.** OU `service` grants nothing alone. A fixed list (`SERVICES`) names each service this system is built with (`svc-edge-ha`, `svc-rehome`, `svc-replay`, `svc-health`) and the one action it is built for. Services never sign in at a console (`service` is not a sign-in role); they present their own certificate (`TrustStore::check_identity`).
4. **Engineers sign in** (added to `SIGN_IN_ROLES`) and hold only `CONFIG_PUSH`. Signing in opens a view session; it grants nothing else.
5. **The edge knows its site** (`EdgeSessions::with_site`, from its signed site configuration). An edge with no site allows no action at all.

## The matrix (Q4)

At the identity's **own** site. At any other site, or with no site on the card, or on an edge with no site, **every cell is DENY** (`SITE_MISMATCH`, `SITE_MISSING`, `TARGET_SITE_UNSET`).

| Identity | TRACK_OVERRIDE | TRACK_RECLASSIFY | ENGAGEMENT_HOLD | ALERT_ACK | CONFIG_PUSH | VIP_TAKEOVER | SENSOR_REHOME | TELEMETRY_REPLAY | HEALTH_REPORT |
|---|---|---|---|---|---|---|---|---|---|
| operator | ALLOW | ALLOW | ALLOW | ALLOW | deny | deny | deny | deny | deny |
| supervisor | ALLOW | ALLOW | ALLOW | ALLOW | deny | deny | deny | deny | deny |
| engineer | deny | deny | deny | deny | ALLOW | deny | deny | deny | deny |
| service `svc-edge-ha` | deny | deny | deny | deny | deny | ALLOW | deny | deny | deny |
| service `svc-rehome` | deny | deny | deny | deny | deny | deny | ALLOW | deny | deny |
| service `svc-replay` | deny | deny | deny | deny | deny | deny | deny | ALLOW | deny |
| service `svc-health` | deny | deny | deny | deny | deny | deny | deny | deny | ALLOW |
| any other service name | deny | deny | deny | deny | deny | deny | deny | deny | deny |
| any other role (`admin`, `data-officer`, …) | deny | deny | deny | deny | deny | deny | deny | deny | deny |

The unit test `the_whole_matrix_at_the_own_site` pins this table; changing a grant means changing the test.

## Nothing loosened

- The session rules decide first and are unchanged: no control while read-only, while isolated without the two-person co-sign, past the token's expiry, or while the security log is down. A-11 can only add refusals.
- Engineers signing in is the one widening, and it is the story's requirement. An engineer's session holds `CONFIG_PUSH` at its own site and nothing else; while isolated, even that needs a supervisor's co-sign (Principle 4).
- Seeing never stops (Principle 3): a card from another site, or with no site, may still open a view session.

## For HZ-3 (#381)

Every decision is one `security.audit.v1` event whose `action` is the [`Action`] name and whose `threat_indicators` name the refusal. `Action::class` separates `TrackControl` from `ConfigPush`, so "5 track overrides in 10 minutes by one person, or any configuration push without a co-sign" (Q5) can be counted from the events without new fields.

## Not decided here

- Directory side (FreeIPA groups and a site attribute mapped into Keycloak's token for the A-1b gateway path). The Rust card path carries site today; the Keycloak realm does not yet.
- Whether core failover controls (C-7, CORE-5) become site- or region-scoped. They stay supervisor-only at the core, unchanged.
- Whether a co-signing supervisor must belong to the edge's site (A-5a checks "on site", not the card's site).
