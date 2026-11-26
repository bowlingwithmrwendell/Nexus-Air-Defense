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
- `Phase-3-Backlog.MD` — Definition of Ready and Definition of Done
- `.github/ISSUE_TEMPLATE/story.md` — story template
