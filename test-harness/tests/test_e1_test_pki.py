"""E-1 (#58): the test PKI is generated at test time, usable from the harness, and no
private key or certificate is ever committed to the repo.

Certificate contents (expired, wrong issuer, revoked, signatures) are proven in Rust:
crates/test-pki/tests/fixtures.rs. These tests prove the harness side.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from nexus_harness.pki import CARD_NAMES, REPO_ROOT, make_test_pki
from nexus_harness.target import Unsupported

PEM_PRIVATE_KEY = "PRIVATE KEY-----"
PEM_CERT = "-----BEGIN CERTIFICATE-----"
PEM_BLOCKS = (b"PRIVATE KEY-----", b"CERTIFICATE-----", b"X509 CRL-----")


@pytest.fixture
def pki(tmp_path: Path):
    try:
        return make_test_pki(tmp_path / "pki")
    except Unsupported as exc:
        pytest.skip(f"test PKI tool not built: {exc}")


def test_harness_gets_every_card_and_the_revocation_list(pki):
    for name in CARD_NAMES:
        assert pki.cert(name).read_text().startswith(PEM_CERT), name
        assert PEM_PRIVATE_KEY in pki.key(name).read_text(), name
    assert "BEGIN X509 CRL" in pki.crl.read_text()
    assert pki.revoked_serials == [pki.serial("revoked")]
    assert pki.serial("operator") not in pki.revoked_serials


def test_files_live_outside_the_repo_and_keys_are_owner_only(pki):
    assert REPO_ROOT.resolve() not in pki.directory.resolve().parents
    if os.name == "posix":
        for name in CARD_NAMES:
            assert stat.S_IMODE(pki.key(name).stat().st_mode) == 0o600, name


def test_each_run_makes_a_new_ca(tmp_path: Path, pki):
    try:
        again = make_test_pki(tmp_path / "again")
    except Unsupported as exc:
        pytest.skip(str(exc))
    assert again.cert("ca").read_text() != pki.cert("ca").read_text()
    assert again.serial("operator") != pki.serial("operator")


def test_tool_refuses_to_write_inside_the_repo(pki):
    with pytest.raises(RuntimeError, match="refusing to write test keys"):
        make_test_pki(REPO_ROOT / "test-harness" / "pki-must-not-exist")
    assert not (REPO_ROOT / "test-harness" / "pki-must-not-exist" / "operator.key.pem").exists()
    (REPO_ROOT / "test-harness" / "pki-must-not-exist").rmdir()


def test_no_private_key_or_certificate_is_committed():
    """Runs on every target, without the Rust tool: scans every tracked file."""
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True
        ).stdout.split(b"\0")
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    offenders = []
    for rel in filter(None, tracked):
        path = REPO_ROOT / rel.decode()
        if not path.is_file() or path.suffix in {".jpg", ".png"}:
            continue
        # A real PEM block starts its line with the header; code that only mentions the
        # header inside a string (like this file) does not.
        for line in path.read_bytes().splitlines():
            if line.startswith(b"-----BEGIN ") and line.endswith(PEM_BLOCKS):
                offenders.append(rel.decode())
                break
    assert offenders == [], f"PEM keys or certificates committed: {offenders}"
