"""G-3 (#54): every AI-assisted pull request names the person accountable for it.

Run by `.github/workflows/pr-governance.yml` on every pull request event. It reads the PR body
and labels from the event file and fails the check when:

  * the AI use section (G-1) is missing;
  * no "Accountable approver" is named, or the name is not a GitHub login;
  * the named approver is a bot or an AI tool, or is not one of the code owners;
  * the PR carries both `approved` and `changes-requested`.

GitHub Free does not block a merge on a failed check in a private repository; the failed check
is the signal, and the nightly audit (main-audit) flags any merge that slipped past it.
Plain Python, no packages.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

# The same pattern as the nightly audit's (main-audit.yml); a test keeps the two identical.
APPROVER_PATTERN = r"^\s*-?\s*\*\*Accountable approver:?\*\*:?\s*@?([A-Za-z0-9][A-Za-z0-9-]{0,38})\s*$"
APPROVER = re.compile(APPROVER_PATTERN, re.MULTILINE | re.IGNORECASE)
# Names an AI tool or a bot goes by. Accountability never sits with a tool (G-3).
NOT_A_PERSON = re.compile(r"(\[bot\]$|^(claude|copilot|chatgpt|openai|gemini|codex|github-actions|dependabot|renovate)\b)",
                          re.IGNORECASE)


def owners(codeowners: str) -> set[str]:
    """Every @login named in CODEOWNERS (teams, with a slash, are not people and are skipped)."""
    found = set()
    for line in codeowners.splitlines():
        line = line.split("#", 1)[0]
        for word in line.split()[1:]:
            if word.startswith("@") and "/" not in word:
                found.add(word[1:].lower())
    return found


def approver(body: str) -> str | None:
    m = APPROVER.search(body or "")
    return m.group(1) if m else None


def problems(body: str, labels: list[str], code_owners: set[str]) -> list[str]:
    out = []
    body = body or ""
    if not re.search(r"^##\s*AI use", body, re.MULTILINE | re.IGNORECASE):
        out.append("The AI use section (G-1) is missing from the pull request description.")
    who = approver(body)
    if who is None:
        out.append('No "Accountable approver" named: add a line "- **Accountable approver:** <GitHub login>".')
    elif NOT_A_PERSON.search(who):
        out.append(f'"{who}" is a bot or an AI tool; the accountable approver must be a person.')
    elif who.lower() not in code_owners:
        out.append(f'"{who}" is not a code owner (CODEOWNERS); the accountable approver must be one.')
    names = {l.lower() for l in labels}
    if {"approved", "changes-requested"} <= names:
        out.append("The pull request is labelled both approved and changes-requested.")
    return out


def main() -> int:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    pr = event["pull_request"]
    root = Path(os.environ.get("GITHUB_WORKSPACE", "."))
    code_owners = owners((root / "CODEOWNERS").read_text())
    found = problems(pr.get("body") or "", [l["name"] for l in pr.get("labels", [])], code_owners)
    who = approver(pr.get("body") or "")
    if found:
        for p in found:
            print(f"::error::{p}")
        return 1
    print(f"Accountable approver: {who} (a code owner). "
          f"Merge only after {who} adds the `approved` label.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
