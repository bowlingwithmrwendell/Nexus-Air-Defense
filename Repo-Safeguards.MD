# Repo Safeguards (free tier)

**Budget rule:** development uses free-tier tools only. GitHub Free does not enforce branch rules on a private repository, so `main` is protected by process plus four free safeguards. We revisit a paid plan only if a second person gets write access.

| # | Safeguard | What it does | Where |
|---|---|---|---|
| 1 | Pull-request-only rule | Every change reaches `main` through a pull request with CI green and the checklist ticked | Process (Definition of Done) |
| 2 | Local pre-push hook | Refuses `git push` straight to `main` from your machine | `.github/pre-push` |
| 3 | Nightly audit | Checks every commit on `main` from the last 26 hours; any commit without a merged PR opens an alert issue | `.github/workflows/main-audit.yml` |
| 4 | Code owners | Auto-requests the owner's review on every pull request | `CODEOWNERS` |

## CI checks on every pull request

| Check name | Workflow | What it proves |
|---|---|---|
| `secrets` | `.github/workflows/secret-scan.yml` | No commit on the branch holds a secret (gitleaks with `.gitleaks.toml`), planted test secrets are still caught, no key or certificate file is committed, and no AI tool is part of the shipped system (G-4) |
| `simulator` | `.github/workflows/failover-tests.yml` | The Python harness (all 59 test-plan cases) passes against the simulator |
| `rust` | `.github/workflows/rust-ci.yml` | Every Rust crate and service is formatted, lint-clean (warnings are errors), builds, passes its tests, and has no known-vulnerable dependency (`cargo audit`) |

Both must be green before a pull request is merged (Definition of Done). If the repo later moves to a plan that enforces branch rules, require exactly these two check names on `main`.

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

## If the audit raises an alert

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
