"""G-3 (#54): every AI-assisted pull request names its accountable human approver.

Tests the check that `.github/workflows/pr-governance.yml` runs on every pull request, against
the repo's real CODEOWNERS and pull request template, and keeps the nightly audit's pattern the
same as the check's.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("pr_governance", ROOT / ".github/scripts/pr_governance.py")
gov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gov)

OWNERS = gov.owners((ROOT / "CODEOWNERS").read_text())
TEMPLATE = (ROOT / ".github/pull_request_template.md").read_text()


def body(approver_line: str) -> str:
    return f"## Summary\nx\n\n## AI use (G-1)\n\n- **Tool:** Claude Code\n{approver_line}\n"


def test_the_code_owner_is_the_only_person_listed():
    assert OWNERS == {"bowlingwithmrwendell"}


def test_the_empty_template_is_refused_until_a_person_is_named():
    found = gov.problems(TEMPLATE, [], OWNERS)
    assert any("Accountable approver" in p for p in found), found
    filled = TEMPLATE.replace(
        "- **Accountable approver:** <!-- GitHub login of the code owner who approves and merges; "
        "a person, never an AI tool (G-3) -->",
        "- **Accountable approver:** bowlingwithmrwendell")
    assert filled != TEMPLATE, "template line changed: update this test"
    assert gov.problems(filled, ["approved"], OWNERS) == []


@pytest.mark.parametrize("line", [
    "- **Accountable approver:** bowlingwithmrwendell",
    "- **Accountable approver:** @bowlingwithmrwendell",
    "**Accountable approver:** BowlingWithMrWendell",
])
def test_a_named_code_owner_passes(line):
    assert gov.problems(body(line), [], OWNERS) == []


@pytest.mark.parametrize("line, why", [
    ("- **Accountable approver:**", "No \"Accountable approver\""),
    ("- **Accountable approver:** Wendell Killette", "No \"Accountable approver\""),
    ("- **Accountable approver:** claude", "bot or an AI tool"),
    ("- **Accountable approver:** Copilot", "bot or an AI tool"),
    ("- **Accountable approver:** github-actions", "bot or an AI tool"),
    ("- **Accountable approver:** someone-else", "not a code owner"),
    ("- **Human reviewer:** Wendell Killette", "No \"Accountable approver\""),
])
def test_no_person_no_pass(line, why):
    found = gov.problems(body(line), [], OWNERS)
    assert any(why in p for p in found), found


def test_the_ai_use_section_and_one_decision_are_required():
    ok = "- **Accountable approver:** bowlingwithmrwendell"
    assert any("AI use" in p for p in gov.problems(f"## Summary\n{ok}\n", [], OWNERS))
    both = gov.problems(body(ok), ["approved", "changes-requested"], OWNERS)
    assert any("both approved and changes-requested" in p for p in both)


def test_the_workflow_runs_the_check_on_the_event(tmp_path):
    def run(text: str) -> subprocess.CompletedProcess:
        event = tmp_path / "event.json"
        event.write_text(json.dumps({"pull_request": {"body": text, "labels": [{"name": "approved"}]}}))
        env = dict(os.environ, GITHUB_EVENT_PATH=str(event), GITHUB_WORKSPACE=str(ROOT))
        return subprocess.run([sys.executable, str(ROOT / ".github/scripts/pr_governance.py")],
                              env=env, capture_output=True, text=True)
    good = run(body("- **Accountable approver:** bowlingwithmrwendell"))
    assert good.returncode == 0 and "bowlingwithmrwendell" in good.stdout
    bad = run(body("- **Accountable approver:** claude"))
    assert bad.returncode == 1 and "::error::" in bad.stdout


def test_the_nightly_audit_uses_the_same_pattern():
    audit = (ROOT / ".github/workflows/main-audit.yml").read_text()
    m = re.search(r"const m = /(.+)/im\.exec", audit)
    assert m, "audit pattern not found"
    assert m.group(1) == gov.APPROVER_PATTERN
