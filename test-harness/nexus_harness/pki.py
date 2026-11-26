"""Throwaway test PKI for harness tests (E-1, #58).

Runs the Rust tool `nexus-test-pki`, which makes a brand-new test CA, virtual operator and
supervisor cards, expired / wrong-issuer / revoked cards and a revocation list, and writes
them to a temporary directory for this test run only. Nothing is stored in the repo.

    pki = make_test_pki(tmp_path)
    pki.cert("operator")      # Path to operator.cert.pem
    pki.key("supervisor")     # Path to supervisor.key.pem (owner-only, deleted with tmp_path)
    pki.crl                   # Path to revocations.crl.pem
    pki.revoked_serials       # ["4f3a…"]  (hex)

Build the tool once with `cargo build -p nexus-test-pki` (CI's `cargo build --workspace`
already does). Set NEXUS_TEST_PKI_BIN to use a binary somewhere else.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .target import Unsupported

REPO_ROOT = Path(__file__).resolve().parents[2]
CARD_NAMES = ("ca", "operator", "supervisor", "expired", "wrong_issuer", "revoked", "rogue_ca")


def _binary() -> Path:
    override = os.environ.get("NEXUS_TEST_PKI_BIN")
    if override:
        return Path(override)
    bin_dir = Path(os.environ.get("NEXUS_BIN_DIR", REPO_ROOT / "target" / "debug"))
    return bin_dir / "nexus-test-pki"


@dataclass(frozen=True)
class TestPki:
    """Paths to one freshly generated test PKI."""

    __test__ = False  # not a pytest test class

    directory: Path
    manifest: dict

    def cert(self, name: str) -> Path:
        return self.directory / self.manifest["certs"][name]["cert"]

    def key(self, name: str) -> Path:
        return self.directory / self.manifest["certs"][name]["key"]

    def serial(self, name: str) -> str:
        return self.manifest["certs"][name]["serial"]

    @property
    def node_cert(self) -> Path:
        """C-2: the server certificate for the node serving the console (localhost)."""
        return self.directory / "node.cert.pem"

    @property
    def node_key(self) -> Path:
        return self.directory / "node.key.pem"

    @property
    def crl(self) -> Path:
        return self.directory / self.manifest["crl"]

    @property
    def revoked_serials(self) -> list[str]:
        return list(self.manifest["revoked_serials"])


def make_test_pki(directory: Path) -> TestPki:
    """Generates a fresh test PKI in `directory` (must be outside the repo, e.g. tmp_path)."""
    binary = _binary()
    if not binary.is_file():
        raise Unsupported(f"test PKI tool {binary} (build with: cargo build -p nexus-test-pki)")
    out = subprocess.run(
        [str(binary), "--out", str(directory)],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": os.environ.get("PATH", "")},
    )
    if out.returncode != 0:
        raise RuntimeError(f"nexus-test-pki failed: {out.stderr.strip()}")
    manifest_path = Path(out.stdout.strip())
    return TestPki(directory=manifest_path.parent, manifest=json.loads(manifest_path.read_text()))
