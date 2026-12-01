# AI Use Policy — Nexus Air Defense

**Story:** G-1 (#52) · **Feature:** Feature 5 — AI Governance (#51) · **Owner:** Product Owner
**Applies from:** 2026-11-17 (Sprint 1 Planning). Earlier records are left unchanged on purpose; see R-7 in the [risk register](risk-register.md).

## The short version

> **AI drafts. Humans approve and merge. AI is never in the runtime path. No secrets or real operational data go into a prompt.**

## What AI may do

- Draft code, tests, documentation, stories and acceptance criteria.
- Suggest refactors, review comments and test cases.
- Explain code, logs and test results.
- Prepare pull requests for a human to review.

## What AI may not do

- **Approve or merge** a pull request, or push to `main`.
- **Run in the product.** No AI model, AI service or AI API call in the edge, core or console runtime, or anywhere on the air-gapped network.
- **Receive secrets or real data.** No keys, PINs, certificates, tokens, passwords, real operational data or real sensor data in a prompt (R-3).
- **Loosen an access rule.** Any change that would weaken an access rule goes to the Product Owner first, whoever or whatever proposed it.
- **Add a dependency silently.** Every AI-suggested dependency is named and checked in the PR (R-6).

## Data boundary

Added for G-4 (#55). This section is what "no secrets or real data in a prompt" means in practice. If a piece of data isn't listed, treat it as **never** until the Product Owner adds it.

| May go to an AI tool | Never goes to an AI tool |
|---|---|
| Source code, tests, docs, ADRs, stories and backlog text in this repo | **Keys** of any kind: key store keys, link keys, signing keys, TLS private keys, SSH keys, API tokens |
| CI logs and test results, after a check that they hold no secret | The CI **PIN** secret `SOFTHSM_USER_PIN`, any card PIN or SO PIN, and any password |
| Synthetic test data: simulator tracks, made-up aerodromes, fixtures written for tests | Real **certificates** or card certificates from FreeIPA or any real CA, and their requests |
| **Throwaway** test material generated at test time on the developer's machine (the local SoftHSM token and its PIN file, test-PKI keys and certificates). The AI may run the commands that create and use it; its value isn't pasted into a prompt | **Real operational data**: real tracks, live or operational data feeds (including aeronautical data from a provider's live feed), site names and locations, logs from a deployed system |
| Public material: published standards, open-source code and documentation, vendor manuals, and **openly published datasets** anyone can download, such as the FAA NASR files and OurAirports (Product Owner, 2026-11-27; R-1, R-4, R-5) | **Real sensor data** in any form, raw or processed |
| Names of secrets and where they're kept ("the PIN is in the `SOFTHSM_USER_PIN` secret") | Personal data about real people: operators, card holders, accounts |

**How the boundary is kept:**

1. **Test keys and certificates are generated at test time and never committed.** `crates/test-pki` makes the test CA and cards in memory or in a temporary folder; the CI key store token is created fresh in each run. Nothing in the repo holds a private key, a certificate body or a PIN value.
2. **Secret scanning on every pull request and every merge** (`.github/workflows/secret-scan.yml`, the `secrets` check): gitleaks, free and checksum-checked, scans every commit with the rules in `.gitleaks.toml`. A finding fails the check. Planted secrets (a private key, a certificate, a bare DER key, a PIN in a script, a quoted password, a cloud key) are generated at test time and must each fail the scan. Nobody may switch the scanner off for one line (the scanner's inline allow comment) or keep an ignore file (`.gitleaksignore`); a test fails if either appears.
3. **AI tools are never part of the deployed system.** The deployed system runs on an **air-gapped** network. A test fails if an AI SDK appears in the Rust or console lock files, or an AI service address appears in shipped code (`crates/`, `services/`, `console/src/`, `infra/`, `schemas/`).
4. **If a secret does reach a prompt or a commit:** treat it as exposed. Tell the Product Owner, rotate or replace it, and record the event in the sprint record. Removing it from the text doesn't undo the exposure.

## What humans must do

- Review every AI-assisted change against the story's acceptance criteria and write down what they checked (R-1, R-4).
- Review code that touches crypto, authentication, tokens, certificates or keys line by line (R-2).
- Own the outcome. The human who merges is accountable for the change, not the tool. Every pull request names that person as its **Accountable approver** (G-3): a code owner, never an AI tool. They add the `approved` label and merge.

## Disclosure

| Where | What is required | Enforced by |
|---|---|---|
| Every pull request | The **AI use** section in [`.github/pull_request_template.md`](../../.github/pull_request_template.md) is complete: tool used, what AI produced, human reviewer, **accountable approver**, what the reviewer checked, risks touched | Definition of Done item 5 (`Phase-3-Backlog.MD`); the `governance` check (G-3) for the approver |
| Every story created from 2026-11-17 | An **AI governance** line citing the R-numbers that apply | Definition of Ready item 6 (`Phase-3-Backlog.MD`) and the story template |

## Related

- [AI risk register](risk-register.md) (G-2)
- [AI compliance map](compliance-map.md) (G-6): NIST AI RMF and DoD AI ethical principles
- `Phase-3-Backlog.MD` — Definition of Ready and Definition of Done
- `.github/ISSUE_TEMPLATE/story.md` — story template
