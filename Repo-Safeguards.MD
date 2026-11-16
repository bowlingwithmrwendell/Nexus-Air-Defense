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
| `simulator` | `.github/workflows/failover-tests.yml` | The Python harness (all 59 test-plan cases) passes against the simulator |
| `rust` | `.github/workflows/rust-ci.yml` | Every Rust crate and service is formatted, lint-clean (warnings are errors), builds, passes its tests, and has no known-vulnerable dependency (`cargo audit`) |

Both must be green before a pull request is merged (Definition of Done). If the repo later moves to a plan that enforces branch rules, require exactly these two check names on `main`.

Example of a pull request that must not be merged:

```text
✔ simulator   59 cases passed
✖ rust        clippy: unused variable `grant` (warnings are errors)
```

## Set up the hook (once per clone)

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

## Cost

- All four safeguards are free.
- The audit uses about 1 minute of GitHub Actions time per night. Private repos on GitHub Free include a monthly Actions allowance; CI should run on pull requests only to stay well inside it.

## Limits (accepted)

- GitHub Free cannot physically block a push to `main` from the web or from a clone without the hook. The audit detects it within 24 hours.
- CODEOWNERS review is requested, not required.
