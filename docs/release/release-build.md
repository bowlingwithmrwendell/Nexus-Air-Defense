# Release build and signed manifest (RL-1, #475)

**Story:** RL-1 · **Parent:** Feature 6 — Release & Deployment (#388) · **From:** spike SP-6 (`docs/spikes/SP-6-release-rollout.md`) · **Dev:** Gorge · **Test:** AshokK
**Decisions applied (PO, 2026-12-06):** Q1 own P-256 key-store signatures, TUF-style manifest · Q2 2 of 3 different people · Q8 reproducible build is a hard gate · Q9 `Cargo.lock` + vendored sources, no SBOM tool yet.

## In plain English

A release is built **twice**, by two separate machines, from the same tag. If even one byte differs, there is no release. If they match, the build writes a list of every file and its fingerprint (the **manifest**). Two of the three release officers then sign that list, each with their own key, which never leaves their key store. Anyone holding the root's public key can check the release offline: no internet, no GitHub.

```text
 tag v1.4.0
    │
    ▼
 vendor ── Cargo.lock + vendor.tar (every dependency's source, fixed bytes)
    │
    ├─► build A (runner 1, directory src-a) ──┐
    └─► build B (runner 2, directory src-b) ──┴─► nad-release compare
                                                  SAME ─► release.manifest.v1.json (unsigned)
                                                  DIFF ─► NO RELEASE: nexus-edge differs …
    ▼
 officer A signs in key store ─┐
 officer B signs in key store ─┴─► nad-release seal ─► release.wire (nadrel1.…)
    ▼
 nad-release verify release.wire keys.wire <root public key> <bundle dir>
    ACCEPTED release 1.4.0 (floor 1.3.2, rollback to 1.3.2), commit 61b7a12…, 4 artefacts, every file matches
```

## Steps

| # | Who | Where | Command or action |
|---|---|---|---|
| 1 | Release manager | GitHub | Push tag `vX.Y.Z` on a commit merged to `main`, or run **Actions → release-build → Run workflow** |
| 2 | CI | `release-build.yml` | `vendor` → `build` (a and b, separate runners) → `compare`. A mismatch fails the run and names the file |
| 3 | Release manager | GitHub | Download the `release-bundle-unsigned` artefact: binaries, `Cargo.lock`, `vendor.tar`, `release.manifest.v1.json`, `build-comparison.txt` |
| 4 | Officer 1 | Their own machine and key store | `nad-release sign release.manifest.v1.json <their key id> <their key label> > officer1.sig` |
| 5 | Officer 2 (a different person) | Their own machine and key store | same, `> officer2.sig` |
| 6 | Release manager | Any machine | `nad-release seal release.manifest.v1.json officer1.sig officer2.sig > release.wire` |
| 7 | Anyone | Offline | `nad-release verify release.wire keys.wire <root public key hex> <bundle dir>` |

`sign` reads the key store from `NAD_PKCS11_MODULE` and `NAD_TOKEN_LABEL` and the PIN from `SOFTHSM_USER_PIN` (in the field, the officer's YubiHSM PIN), never from the command line. It refuses to sign a manifest a verifier would refuse.

## What is refused

| Case | Indicator |
|---|---|
| One signature only | `RELEASE_BELOW_THRESHOLD:1_OF_2` |
| The same key twice | `RELEASE_DUPLICATE_KEY:rk-a` |
| A key not in the root-signed list | `RELEASE_UNKNOWN_KEY:rk-x` |
| One officer holding two keys in the list | `KEY_LIST_DUPLICATE:officer-a` (the whole list is refused) |
| Manifest changed after signing, or a forged signature next to two good ones | `RELEASE_SIGNATURE_INVALID:rk-…` |
| Key list not signed by the root, or expired | `KEY_LIST_SIGNATUREINVALID`, `KEY_LIST_EXPIRED` |
| Manifest expired (blocks new installs only) | `RELEASE_EXPIRED` |
| `Cargo.lock` or `vendor.tar` missing from the bundle | `RELEASE_MANIFEST_SOURCES_MISSING:…` |
| A file in the bundle not matching the manifest | `NO RELEASE: <file> differs …` |

## The manifest (`schemas/release.manifest.v1.json`)

```json
{
  "schema_version": "1.0.0",
  "version": "1.4.0",
  "floor": "1.3.2",
  "rollback_to": "1.3.2",
  "commit": "61b7a12c8391e9e662a66a46832f363e18f2ffe5",
  "expires": "2027-03-19T00:00:00Z",
  "artefacts": [
    {"name": "Cargo.lock", "size": 98123, "sha256": "…"},
    {"name": "nexus-core", "size": 21456789, "sha256": "…"},
    {"name": "nexus-edge", "size": 30123456, "sha256": "…"},
    {"name": "vendor.tar", "size": 412345678, "sha256": "…"}
  ],
  "binary_allowlist": ["<sha256 of nexus-core>", "<sha256 of nexus-edge>"],
  "pcr_baseline": {"algorithm": "sha256", "pcrs": {"0": "00…00", "7": "00…00"}},
  "replication_frame_version": 1,
  "schemas": ["telemetry.track.v3", "telemetry.track.v2", "system.health.v2", "security.audit.v1", "aero.reference.v1"]
}
```

The release inputs (which files are programs, the PCR baseline, the frame version, the schemas) live in `infra/release/release-inputs.json`. Its PCR baseline is the **development** baseline of the software TPM; it is replaced by the fielded hardware's baseline before a release goes to an operational site (RL-3).

## Not in this story

- The two-person import at the core, and "version must go up / not below the floor" against what a site holds: **RL-2** (#476).
- The root key ceremony, key rotation, and the 21 / 14 / 7-day expiry warnings: **RL-7** (#481). RL-1's key list already has a version and an expiry, and a key not in it is refused.
- Blueprint section 1 gains the manifest in the Google Doc master copy first (Product Owner).
