# ADR-003 — Directory service, hardware card and HSM/TPM

**Story:** F-3 (#32) · **Status:** ACCEPTED — 2026-11-16, Product Owner · **Date:** 2026-11-16
**Depends on:** ADR-001 (Rust), ADR-002 (NATS) · **Rules applied:** Strict access by default · free-tier tools only · air-gapped

## What it must satisfy

| Rule | Source |
|---|---|
| Central, air-gapped directory with role- and attribute-based access (RBAC/ABAC) | FR-3.1 |
| Every session and call uses short-lived tokens (≤ 15 min) checked against device posture and hardware attestation | FR-3.2 |
| **No credential is ever cached on an edge node**; a login from cache is refused and logged | Principle 1, A-2 |
| While cut off: control needs the operator's card **checked by the edge HSM** plus an **on-site supervisor co-sign**, grant ≤ 15 min | Principle 4, A-5 |
| Revocations reach a connected edge within 1 s and are applied before replay on reconnect | A-6, A-7 |
| Every sign-in, co-sign, grant and denial written to the WORM log | Principle 5, A-9 |

## How the pieces fit (recommended)

```
 COMMAND CORE (connected)                          EDGE SITE (may be cut off)
 ┌───────────────────────────────┐                 ┌───────────────────────────────────┐
 │ FreeIPA  ── directory (LDAP)  │                 │ NO directory, NO cached logins     │
 │          ── Dogtag CA: issues │  revocation     │ Edge HSM holds: CA root (public),  │
 │             card + mTLS certs │  list via NATS  │   edge signing key                 │
 │ Keycloak ── card login →      │ ══════════════► │ Card check: chain → CA root,       │
 │   15-min tokens, no offline   │  (ahead of      │   not on revocation list           │
 │   refresh tokens              │   telemetry)    │ + supervisor card co-sign          │
 │ Root CA key: offline, in HSM  │                 │ → 15-min control grant, WORM-logged│
 └───────────────────────────────┘                 └───────────────────────────────────┘
```

Why this keeps the "no cached credentials" rule: when cut off, the edge stores only the **CA's public root** and the **list of revoked cards**. It does not store passwords, tokens or user records. Each person proves who they are with the private key on their own card, every time.

## Options

### Directory and sign-in

| | **A. FreeIPA + Keycloak** | B. Keycloak alone (users stored in Keycloak) | C. Samba Active Directory |
|---|---|---|---|
| Directory | FreeIPA (389 Directory Server, LDAP) | Keycloak's own database | AD-compatible LDAP |
| Certificate authority for cards and mTLS | Built-in (Dogtag) | None; a separate CA is needed | Separate CA needed |
| 15-min tokens, card (X.509) login | Keycloak, configured for X.509 / smart-card login and short token lifespans | Same | Kerberos tickets; no OIDC tokens |
| Fit with "no cached logins" | Offline refresh tokens disabled; the edge never talks to the directory | Same | Windows-style cached logons must be switched off everywhere |
| Cost | Free, open source | Free | Free |

### Hardware card (operators and supervisors)

| | **A. PIV smart card on a FIPS key (e.g., YubiKey 5 FIPS)** | B. Customer-issued PIV/CAC cards | C. One-time-password tokens |
|---|---|---|---|
| Standard | PIV (FIPS 201); FIPS 140-3 Level 2, physical security Level 3 | PIV/CAC | Not a certificate; can't be checked offline against a CA |
| Works offline at the edge | Yes: certificate check against the CA root | Yes, if the customer CA root is loaded into the edge HSM | No |
| Cost | About $88 per person (list) | Paid by the customer | Varies |

### Edge HSM / TPM

| | **A. TPM 2.0 + YubiHSM 2 FIPS** | B. Nitrokey HSM 2 | C. Network HSM appliance |
|---|---|---|---|
| Role | TPM (built into the server, free) does host attestation and disk keys; the YubiHSM holds the edge signing key and checks card signatures | Lower-cost USB HSM | High-assurance rack HSM |
| Validation | YubiHSM 2 FIPS is FIPS 140-3 validated | Open-source hardware; FIPS status to confirm | Typically FIPS 140-3 Level 3 |
| Interface | PKCS#11 (works with the Rust `cryptoki` crate) | PKCS#11 (to confirm) | PKCS#11 |
| Cost | About $950 per edge site (list) | About €109 | Usually five figures; quote needed |

## Recommendation

| Area | Choose |
|---|---|
| Directory + CA | **FreeIPA** (directory, groups for RBAC/ABAC, Dogtag CA) |
| Sign-in and tokens | **Keycloak** with card (X.509) login, access tokens ≤ 15 min, offline refresh tokens **disabled** |
| Card | **PIV smart card on a FIPS 140-3 key** (YubiKey 5 FIPS as the reference), or the customer's own PIV/CAC cards if they issue them |
| Edge | **TPM 2.0** for host attestation + **YubiHSM 2 FIPS** for card checks and the edge signing key |
| Core root CA | Kept **offline**, its key in an HSM; only an intermediate CA is online |

### Budget rule

| Phase | What we use | Cost |
|---|---|---|
| **Development now** | SoftHSM2 (software PKCS#11 token, BSD licence) in place of the HSM; virtual smart cards for test users; FreeIPA and Keycloak in containers | **$0** |
| **First hardware pilot (later, your call)** | 1 YubiHSM 2 FIPS + 3 YubiKey 5 FIPS (operator, supervisor, spare) | About $950 + $264 ≈ **$1,214** list |
| **Production** | Per-site HSMs and cards, or customer-supplied cards | Customer budget |

No hardware is bought as part of this decision.

## Consequences

- Feature 1 stories (A-1 … A-10) build against PKCS#11. The same code runs on SoftHSM2 today and on the YubiHSM later.
- The revocation list is a signed NATS stream (`security.revocations`, ADR-002). It is applied before any replay.
- Tests TC-4.4 and TC-G-01 run against SoftHSM2 and virtual cards in CI.

## To confirm in a Sprint 1 spike

1. Keycloak's X.509 / smart-card authenticator works with PIV certificates, with a 15-minute access-token lifespan and offline tokens disabled.
2. FreeIPA issues PIV-compatible certificates and accepts smart-card login.
3. Card signature checks through PKCS#11 on SoftHSM2 complete fast enough for an operator to sign in without noticeable delay.
4. Nitrokey HSM 2's FIPS status, if a lower-cost option is wanted.

## Decision

- [x] Product Owner approved the recommendation as written (2026-11-16): **FreeIPA + Keycloak**, PIV smart cards on FIPS keys, **TPM 2.0 + YubiHSM 2 FIPS** at the edge, offline root CA. Development uses SoftHSM2 and virtual cards ($0); no hardware is bought by this decision.
