# AI Risk Register — Nexus Air Defense

**Story:** G-2 (#53) · **Feature:** Feature 5 — AI Governance (#51) · **Owner:** Product Owner
**Status:** Living document. Reviewed at every Sprint Review; every change is recorded in the change log below.

This register lists the risks that come from using AI tools to help deliver Nexus, and the control that proves each risk is being managed. It does not cover AI inside the product: under the [AI use policy](policy.md), AI is never in the runtime path.

## How to use it

- Every story created from 2026-11-17 carries an **AI governance** line that cites the R-numbers below that apply to it.
- Every pull request names the R-numbers it touches in its **AI use** section (G-1).
- If a change introduces a risk that is not listed here, add it in the same pull request and record it in the change log.

**Scale:** Likelihood and Impact are rated **H** (high), **M** (medium) or **L** (low).

## Risks

| ID | Risk | Likelihood | Impact | Mitigation | Owner | Control that proves it |
|---|---|---|---|---|---|---|
| **R-1** | AI-generated code is wrong but looks right | H | H | A human reviews every AI-assisted change against the story's acceptance criteria. The linked tests must pass; an AI review alone never approves a merge. | Product Owner | PR **AI use** section names the human reviewer; CI check green before merge |
| **R-2** | AI suggests insecure code (crypto, auth, key handling) | M | H | Vetted libraries only; no hand-rolled crypto. Any code touching tokens, certificates, keys or access rules is reviewed line by line by a human. | Product Owner | PR cites R-2 and records what the reviewer checked; failure-case tests in the story (revoked, expired, wrong-issuer, fail closed) |
| **R-3** | Secrets or sensitive data reach an AI tool | M | H | No secrets, keys, PINs, certificates, real operational data or real sensor data in prompts. Test data is generated at test time; CI secrets stay in CI. | Product Owner | PR checkbox "no secrets or real operational data given to an AI tool"; `.gitignore` and the pre-push hook (`Repo-Safeguards.MD`) |
| **R-4** | Over-reliance on AI (the reviewer rubber-stamps) | M | H | The reviewer writes down what they actually checked. Large AI-generated changes are split so each one can be reviewed properly. | Product Owner | PR field "What the reviewer checked" is filled in, not left as "LGTM" |
| **R-5** | Licence / IP of generated code | L | M | Use only AI tools whose terms give us rights to the output. Never paste third-party code of unknown licence into a prompt or into the repo. | Product Owner | PR **AI use** section names the tool; licence of any new dependency noted in the PR |
| **R-6** | AI-suggested dependencies (supply chain) | M | H | Every new dependency is named in the PR and checked for maintenance and known advisories. Versions are pinned (`Cargo.lock`); `cargo audit` is clean before merge. | Product Owner | PR "New dependencies" checkbox; `cargo audit` result recorded in the PR |
| **R-7** | Governance added mid-project (gap in Sprint 0 records) | H (already happened) | M | Governance applies from 2026-11-17 forward. Earlier stories and records are left unchanged on purpose; when a pre-governance story is refined, its governance is added as a comment, not by rewriting history. | Product Owner | Feature 5 (#51); refinement comments on pre-governance stories; this register's change log |

## Review cadence

At every Sprint Review the Product Owner:

1. Reads each risk and confirms the likelihood, impact and control still hold.
2. Checks a sample of the sprint's merged pull requests for a complete **AI use** section.
3. Adds, changes or retires risks, and records the change below.

## Change log

| Date | Change | By |
|---|---|---|
| 2026-11-18 | Register created with R-1 to R-7 (G-2, Sprint 1) | Product Owner (drafted with AI assistance; see the PR's AI use section) |
