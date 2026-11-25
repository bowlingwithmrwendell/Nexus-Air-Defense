# Infrastructure as code

Air-gapped deployment definitions for edge sites and command-core regions:
hardened Linux hosts (PREEMPT_RT kernel at the edge), NATS leaf nodes and core clusters (ADR-002),
FreeIPA and Keycloak (ADR-003).

Tool choice (A-1c, #127): **Ansible** — see [deploy/README.md](deploy/README.md) for why. Free and open-source tools only.

- `deploy/` — the sign-in site (FreeIPA, Keycloak, gateway) from code.
- `spike-a1b/` — the A-1b card sign-in checks; `DEPLOYED=1` runs them against a site `deploy/` built.
