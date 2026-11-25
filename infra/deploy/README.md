# infra/deploy — the sign-in site from code (A-1c, #127)

**Tool choice: Ansible** (`ansible-core`, built-in modules only; free and open source).
Chosen over OpenTofu because the job is configuring hosts and services (FreeIPA, Keycloak,
PostgreSQL, the gateway), not creating cloud resources, and NAD sites are air-gapped: Ansible
needs only SSH or a local run, no state backend and no provider downloads.

## What it builds

| Role | Builds | Notes |
|---|---|---|
| preflight | nothing | Stops if a secret is missing or short, or a CI-only shortcut is set on a non-CI site |
| freeipa | FreeIPA, `nad-operators` group, `nadCardP256` profile, `nadCardUsers` CA ACL | CA list: new every hour, valid 78 h (ADR-006); a fresh list is issued after a change |
| keycloak | PostgreSQL + Keycloak in production mode (`start`, not `start-dev`), realm `nad` | No published port: reachable only through the gateway |
| gateway | NAD sign-in gateway | The only published port (8443) |
| verify | nothing (read-only) | Checks production mode, no stray ports, CA list valid ≥ 72 h |

Every step is safe to run again: a second run reports `changed=0` (CI checks this).

## Run it

```bash
export NAD_WORK=/path/to/work NAD_GW_BIN=/path/to/nexus-signin-gateway
export NAD_IPA_ADMIN_PW=... NAD_IPA_DM_PW=... NAD_KC_ADMIN_PW=... NAD_KC_DB_PW=...   # from the site's secret store
cd infra/deploy && ansible-playbook site.yml
```

Secrets come only from the environment at run time. None are in this repo, cached or written
to disk by the playbook. No secret, key, PIN or real data belongs in an inventory file.

## Sites

- `inventory/ci.yml` — the test site: one GitHub runner, everything in containers
  (`.github/workflows/signin-deploy.yml`). Settings marked `ci_only_` exist only because a
  throwaway runner needs them; preflight refuses them anywhere else.
- `inventory/production.example.yml` — the shape of a real site. Preflight refuses non-CI sites
  until the host roles (installs on hardened Linux, not containers) are written in a later story.

## Known CI-site limit

On the CI runner the secrets are visible to anyone who can run `docker inspect` on that runner,
as in the A-1b spike. The runner is thrown away after the run and the secrets are random per run.
A real site uses the host roles, not containers.
