# Release keys: ceremony, rotation, expiry (RL-7, #481)

**Story:** RL-7 · **Parent:** Feature 6 — Release & Deployment (#388) · **From:** spike SP-6 · **Dev:** Jerald · **Test:** AshokK
**Builds on:** RL-1 (#475, the signed manifest and the root-signed key list) · HZ-2 (ADR-019 warning ladder) · ADR-008 (key ceremony) · **Decision applied:** SP-6 Q7, a no-rollback release only with Product Owner approval.

## In plain English

One **root key** is made once, at a ceremony, on an offline machine, with two people present. It never leaves its key store and is never online. Its only job is to sign the **key list**: who the release officers are, which key is the Product Owner's, and until when the list is good. Every node carries the root's public key and the current list.

- **Rotation:** a new list (version + 1) signed by the same root replaces the old one. A list that is older, the same, or skips a version is refused.
- **Expiry:** the key list and every manifest have an expiry date. People are warned on the same days as for certificates (ADR-019). An expired list or manifest stops new installs; running software is never stopped.
- **Raising the floor:** a release that raises the rollback floor, or has no rollback at all, also needs the Product Owner's signed approval **of that exact release**.

```text
 KEY CEREMONY (offline machine, root key store, two people, audit record)
   nad-release generate-key root-2026                          ─► root public key (carried to every node)
   each officer:    nad-release generate-key rk-<name>          (in their own key store)
   Product Owner:   nad-release generate-key po-<name>          (in their own key store)
   nad-release key-list 1 2027-12-31T00:00:00Z root-2026 \
       rk-a=officer-a=<pub> rk-b=officer-b=<pub> rk-c=officer-c=<pub> --po po-1=<PO>=<pub>
                                                               ─► keys-v1.wire (checked before it leaves)
 LATER
   rotate:   key-list 2 … (same root)  ─► nad-release rotate keys-v1.wire keys-v2.wire <root pub>
   warn:     nad-release warnings keys-v2.wire <root pub> release.wire
   floor:    nad-release approve-floor release.manifest.v1.json po-<name>   (Product Owner)
             nad-release check-floor release.wire keys-v2.wire <root pub> <held floor> po.approval
```

## The ceremony, step by step

| # | Who | Action | Record |
|---|---|---|---|
| 1 | Ceremony lead + witness (two people) | Boot the offline ceremony machine (no network), open the root key store | Names, date, machine serial in the audit record |
| 2 | Ceremony lead | `nad-release generate-key root-<year>`: the root key is made **inside** the store, non-extractable; an existing label is never overwritten | Root public key, read aloud and written down by the witness |
| 3 | Each release officer (3) and the Product Owner | `nad-release generate-key <label>` in **their own** key store; hand over the printed public key | Each public key, checked aloud |
| 4 | Ceremony lead | `nad-release key-list 1 <expires> root-<year> …` with every officer and `--po`. The tool refuses the list if one person holds two keys, the PO is also an officer, or fewer than 2 officers are named; it checks the signed list with the root public key before printing it | `keys-v1.wire` written to write-once media |
| 5 | Witness | Confirms the root public key on the media matches step 2 | Signed audit record |
| 6 | Both | Root key store locked away offline; opened only for the next rotation | Custody log |

Two people at every step, as for the ADR-008 track-key ceremony.

## What is refused

| Case | Indicator |
|---|---|
| Key list not signed by the root | `KEY_LIST_SIGNATUREINVALID` |
| One officer holding two keys, or the Product Owner also a release officer | `KEY_LIST_DUPLICATE:<person>` |
| Rotation to an older, equal or skipped version | `KEY_LIST_NOT_NEXT_VERSION:held_3_got_5` |
| A signature by a key rotated out of the list | `RELEASE_UNKNOWN_KEY:<key id>` |
| Key list or manifest expired | `KEY_LIST_EXPIRED`, `RELEASE_EXPIRED` (new installs only) |
| Floor raised (or no rollback) without approval | `FLOOR_RAISE_NOT_APPROVED` |
| Approval signed by anyone but the Product Owner's listed key | `FLOOR_APPROVAL_NOT_FROM_PO` |
| Approval made for another release or another manifest | `FLOOR_APPROVAL_FOR_ANOTHER_RELEASE` |
| Key list with no Product Owner key: no floor raise is possible | `FLOOR_RAISE_NO_PO_KEY` |

## Expiry ladder (ADR-019, the same days as certificates)

| Time left | Tier | Example message |
|---|---|---|
| more than 21 days | none | |
| 21 days | ADVISORY | `ADVISORY: Release key list v7 expires in 21 day(s) (2027-01-31T00:00:00Z); no release can be verified after that; rotate the keys` |
| 14 days | CAUTION | |
| 7 days | WARNING | `WARNING: Release 1.4.0 manifest expires in 7 day(s) (…); new installs stop after that (running software keeps running); re-sign or release again` |
| 2 days | WARNING P1 | |
| expired | refused | new installs stop; nothing already running is stopped |

The thresholds are read from `nexus_cert_renewal::Policy::PRODUCTION`, so if ADR-019 changes, release keys and manifests follow.

## Keys expire with their list

A release key has no separate expiry date: it is good while it is in an in-date list. To retire a key early (officer leaves, key lost), the root signs the next list without it; from then on its signatures are refused (`a_rotated_out_key_can_no_longer_sign`).

## Not in this story

- Raising the floor is checked against the floor a site **holds**: the core calls `check_floor` at import, in **RL-2** (#476).
- Showing the expiry warnings on the operators' screens goes through the C-3 alert path when the core holds releases (RL-2 / RL-3). This story gives the ladder and the messages (`nad-release warnings`).
- Changing the root itself is a new ceremony with the new root public key carried to every node. Not automated.
