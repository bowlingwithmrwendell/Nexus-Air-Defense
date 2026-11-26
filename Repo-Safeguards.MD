# Repo Safeguards (free tier)

**Budget rule:** development uses free-tier tools only. GitHub Free does not enforce branch rules on a private repository, so `main` is protected by process plus five free safeguards. We revisit a paid plan only if a second person gets write access.

| # | Safeguard | What it does | Where |
|---|---|---|---|
| 1 | Pull-request-only rule | Every change reaches `main` through a pull request with CI green and the checklist ticked | Process (Definition of Done) |
| 2 | Local pre-push hook | Refuses `git push` straight to `main` from your machine | `.github/pre-push` |
| 3 | Nightly audit | Checks every commit on `main` from the last 26 hours; any commit without a merged PR opens an alert issue | `.github/workflows/main-audit.yml` |
| 4 | Code owners | Auto-requests the owner's review on every pull request | `CODEOWNERS` |
| 5 | Named human approver (G-3, #54) | Every pull request names its **accountable approver**: a person and a code owner, never an AI tool. The `governance` check fails without one; the nightly audit flags any merge without the `approved` label or not merged by the named approver | `.github/workflows/pr-governance.yml`, `main-audit.yml` |

## CI checks on every pull request

| Check name | Workflow | What it proves |
|---|---|---|
| `secrets` | `.github/workflows/secret-scan.yml` | No commit on the branch holds a secret (gitleaks with `.gitleaks.toml`), planted test secrets are still caught, no key or certificate file is committed, and no AI tool is part of the shipped system (G-4) |
| `simulator` | `.github/workflows/failover-tests.yml` | The Python harness (all 59 test-plan cases) passes against the simulator |
| `rust` | `.github/workflows/rust-ci.yml` | Every Rust crate and service is formatted, lint-clean (warnings are errors), builds, passes its tests, and has no known-vulnerable dependency (`cargo audit`) |
| `governance` | `.github/workflows/pr-governance.yml` | The pull request has the AI use section and names its accountable approver: a GitHub login that is a code owner, not a bot or AI tool (G-3) |

All three must be green before a pull request is merged (Definition of Done). If the repo later moves to a plan that enforces branch rules, require exactly these three check names on `main`.

Example of a pull request that must not be merged:

```text
✔ simulator   59 cases passed
✖ rust        clippy: unused variable `grant` (warnings are errors)
```

The `secrets` check (G-4, #55) must be green too. A finding is never ignored or allowlisted; the secret is treated as exposed and replaced (see the data boundary in `docs/ai-governance/policy.md`).

## Set up the hook (once per clone)

Needed only on a computer that has its own copy (clone) of the repo and pushes with git. Work done in the GitHub website does not use the hook; the nightly audit covers it. Install it right after the first `git clone`:

```sh
cp .github/pre-push .git/hooks/pre-push
chmod +x .git/hooks/pre-push
```

Example:

```text
$ git push origin main
Blocked: direct push to main is not allowed.
Push your branch and open a pull request instead:
  git push origin HEAD:<your-branch>
```

## Who approves and merges (G-3)

AI tools draft and open pull requests; they never approve or merge them. Each pull request names one **accountable approver** in its AI use section:

```text
- **Accountable approver:** bowlingwithmrwendell
```

That person reviews the change, adds the `approved` label, and merges it. The nightly audit checks every merge from the last 26 hours: `approved` label present, merged by a person (not a bot), and that person is the one named.

## If the audit raises an alert

For "Merge without a named human approver": the code owner reviews each listed change now and records the review on its pull request.

1. Open the issue "Direct commit to main detected".
2. Review each listed commit.
3. If it should not be on `main`, revert it **through a pull request**.
4. Close the issue with a note on what happened.

## Proof the audit works (F-7, 2026-11-17)

| Step | Result |
|---|---|
| Test file `audit-test.md` committed straight to `main` (commit `d216fcd`) | Commit landed, as GitHub Free allows |
| `main-audit` run by hand (Actions → main-audit → Run workflow) | Run failed on purpose and opened issue #46 "Direct commit to main detected (1)" listing only `d216fcd` |
| Test file removed through a pull request; #46 closed | `main` back to its earlier content |

## Cost

- All four safeguards are free.
- The audit uses about 1 minute of GitHub Actions time per night. Private repos on GitHub Free include a monthly Actions allowance; CI should run on pull requests only to stay well inside it.
  **Updated 2026-11-26 (Product Owner):** Rust CI also runs once on each merge to `main`. A pull request can reuse build caches only from its own branch or from `main`; with PR-only runs every PR built from cold (about 12 minutes). The merge run keeps a warm cache on `main`, so PR runs are shorter and total Actions time goes down.

## Limits (accepted)

- GitHub Free cannot physically block a push to `main` from the web or from a clone without the hook. The audit detects it within 24 hours (or at once when run by hand).
- CODEOWNERS review is requested, not required.
- A failed `governance` check does not block the merge button on GitHub Free; the merge would be flagged by the nightly audit within 24 hours.
- The audit sees which GitHub account merged, not who sat at the keyboard. AI tools here act through the owner's account to open pull requests, so the rule that they never merge is kept by process (the AI use policy) and shown by the `approved` label the owner adds.
