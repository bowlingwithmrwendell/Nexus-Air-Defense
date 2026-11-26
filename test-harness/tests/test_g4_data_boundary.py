"""G-4 (#55): AI tool data boundary and secret scanning.

What these tests hold the repo to:

  1. Secret scanning: gitleaks, with the repo's `.gitleaks.toml`, fails on every kind of planted
     secret this project handles, and passes the references the project uses on purpose
     (`$(cat …/.pin)`, `${{ secrets.X }}`). The planted secrets are generated here, at test time.
  2. No secret, key or certificate file is committed, and nobody can switch the scanner off for one
     line (the inline allow comment) or one finding (`.gitleaksignore`) without this test failing.
  3. AI tools are never part of the deployed system: no AI SDK in the Rust lock file or the console
     lock file, and no AI service address in the code that ships.
  4. The written data boundary is in the AI use policy (G-1).

The scan tests need the gitleaks binary. The `secrets` job in `.github/workflows/secret-scan.yml`
installs it (pinned and checksum-checked) and sets NAD_REQUIRE_GITLEAKS=1, so there a missing
binary is a failure, not a skip.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import re
import secrets
import shutil
import string
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".gitleaks.toml"
GITLEAKS = shutil.which("gitleaks")
POLICY = ROOT / "docs/ai-governance/policy.md"
WORKFLOW = ROOT / ".github/workflows/secret-scan.yml"


def need_gitleaks() -> str:
    if GITLEAKS:
        return GITLEAKS
    if os.environ.get("NAD_REQUIRE_GITLEAKS") == "1":
        pytest.fail("NAD_REQUIRE_GITLEAKS=1 but gitleaks is not on PATH")
    pytest.skip("gitleaks is not installed here; the `secrets` CI job runs these with it")


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    return [p for p in out.decode().split("\0") if p]


# ---------- planted secrets, all generated now ----------

def rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def bare_der_key() -> str:
    der = ec_key().private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return base64.b64encode(der).decode()


def cert_pem() -> str:
    key = ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "planted-test-cert")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


ENV_NAME = "SOFTHSM_USER_PIN"  # a name, not a value; written so this file never looks like a PIN assignment


def pin() -> str:
    return "".join(secrets.choice(string.digits) for _ in range(8))


def aws_key() -> str:
    return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))


PLANTED = {
    "pem-private-key": ("keys/edge.key.txt", lambda: rsa_pem(), "private-key"),
    "pem-certificate": ("certs/ca.txt", lambda: cert_pem(), "nad-pem-certificate"),
    "bare-der-key": ("config/key.yaml", lambda: f"key: {bare_der_key()}\n", "nad-bare-der-key"),
    "env-pin": ("scripts/run.sh", lambda: f"export {ENV_NAME}={pin()}\n", "nad-env-pin-or-password"),
    "quoted-pin": ("tools/setup.py", lambda: f'user_pin = "{pin()}"\n', "nad-quoted-pin-or-password"),
    "quoted-password-yaml": ("deploy/vars.yml", lambda: f'admin_password: "{pin()}x{pin()}"\n',
                             "nad-quoted-pin-or-password"),
    "cloud-key (default rules on)": ("notes.md", lambda: f"aws_access_key_id = {aws_key()}\n", "aws-access-token"),
}

# References the project uses on purpose: never a finding.
CLEAN = {
    "ci.yml": "env:\n  SOFTHSM_USER_PIN: ${{ secrets.SOFTHSM_USER_PIN }}\n",
    "local.sh": 'export SOFTHSM_USER_PIN="$(cat /tmp/nad-hsm/.pin)"\nCARD_PIN="$(rand | cut -c1-8)"\n',
    "lib.rs": 'const PIN_ENV: &str = "SOFTHSM_USER_PIN";\nfn open(pin: &str, password: String) {}\n'
              'let s = "-----BEGIN CERTIFICATE-----\\n";\n',
}


def scan(repo: Path, files: dict[str, str]) -> tuple[int, list[dict]]:
    """Commit `files` into a fresh git repo with the real config and scan it as CI does."""
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    shutil.copy(CONFIG, repo / ".gitleaks.toml")
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", "planted"], check=True)
    report = repo.parent / f"{repo.name}.json"
    r = subprocess.run(
        [need_gitleaks(), "git", str(repo), "--no-banner", "--redact", "-c", str(repo / ".gitleaks.toml"),
         "-f", "json", "-r", str(report)],
        capture_output=True, text=True,
    )
    return r.returncode, json.loads(report.read_text() or "[]")


@pytest.mark.parametrize("case", list(PLANTED))
def test_planted_secret_fails_the_scan(tmp_path, case):
    rel, make, rule = PLANTED[case]
    code, findings = scan(tmp_path / "repo", {rel: make()})
    assert code == 1, f"{case}: gitleaks exit {code}, expected 1 (leak found)"
    assert rule in {f["RuleID"] for f in findings}, f"{case}: rules found {[f['RuleID'] for f in findings]}"


def test_references_to_secrets_are_not_findings(tmp_path):
    code, findings = scan(tmp_path / "repo", CLEAN)
    assert code == 0, [(f["RuleID"], f["File"], f["StartLine"]) for f in findings]


def test_repo_history_has_no_secrets():
    """Same scan as the `secrets` CI job: every commit on this checkout, with the repo config."""
    r = subprocess.run(
        [need_gitleaks(), "git", str(ROOT), "--no-banner", "--redact", "-c", str(CONFIG)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr


# ---------- nothing committed, no off switch ----------

KEY_FILE = re.compile(r"\.(pem|key|crt|cer|der|p8|p12|pfx|jks|keystore|kdbx|pin)$|(^|/)\.env$|(^|/)id_(rsa|ecdsa|ed25519)$",
                      re.I)


def test_no_key_or_certificate_files_are_committed():
    found = [p for p in tracked_files() if KEY_FILE.search(p)]
    assert found == [], f"generate these at test time instead (crates/test-pki): {found}"


def test_scanner_cannot_be_switched_off_in_the_repo():
    assert not (ROOT / ".gitleaksignore").exists(), ".gitleaksignore hides findings; fix the finding instead"
    marker = "gitleaks" + ":allow"  # split so this file does not contain the marker itself
    hits = []
    for rel in tracked_files():
        try:
            if marker in (ROOT / rel).read_text(errors="ignore"):
                hits.append(rel)
        except (IsADirectoryError, FileNotFoundError):
            pass
    assert hits == [], f"inline scanner opt-outs found: {hits}"


def test_secrets_job_pins_and_checks_the_scanner():
    wf = WORKFLOW.read_text()
    assert re.search(r"GITLEAKS_VERSION:\s*\d+\.\d+\.\d+", wf), "version must be pinned"
    assert re.search(r"GITLEAKS_SHA256:\s*[0-9a-f]{64}\b", wf), "download must be checksum-checked"
    assert "sha256sum -c" in wf
    assert "fetch-depth: 0" in wf, "the scan must see every commit, not just the last one"
    assert "-c .gitleaks.toml" in wf
    assert "NAD_REQUIRE_GITLEAKS: \"1\"" in wf, "in CI a missing scanner must fail, not skip"
    assert "continue-on-error" not in wf, "the scan may never be advisory"


# ---------- AI tools are never part of the deployed system ----------

AI_PACKAGES = re.compile(
    r"^(anthropic|claude|openai|async-openai|ollama|ollama-rs|llm|llm-chain|langchain|langchain-rust|"
    r"rig-core|genai|mistralai|cohere|google-generativeai|@google/generative-ai|@anthropic-ai/.+|"
    r"ai|@ai-sdk/.+|transformers|candle-transformers|llama-cpp.*|huggingface.*|hf-hub|tokenizers|tiktoken.*|"
    r"github-copilot.*|copilot.*)$",
    re.I,
)
AI_HOSTS = re.compile(
    r"api\.anthropic\.com|claude\.ai|api\.openai\.com|openai\.azure\.com|generativelanguage\.googleapis\.com|"
    r"aiplatform\.googleapis\.com|bedrock-runtime|api\.mistral\.ai|api\.cohere\.|huggingface\.co|"
    r"copilot\.github|localhost:11434",
    re.I,
)
# What ships: the Rust services and crates, the console, and the deployment files.
RUNTIME_DIRS = ("crates/", "services/", "console/src/", "infra/", "schemas/")
# Lines where a crate names an AI tool to refuse it, not to use it.
AI_HOST_ALLOWED: set[str] = set()


def cargo_packages() -> list[str]:
    return re.findall(r'^name = "([^"]+)"', (ROOT / "Cargo.lock").read_text(), re.M)


def console_packages() -> list[str]:
    lock = json.loads((ROOT / "console/package-lock.json").read_text())
    return [p.split("node_modules/")[-1] for p in lock.get("packages", {}) if p]


def test_no_ai_sdk_in_the_rust_build():
    pkgs = cargo_packages()
    assert len(pkgs) > 50, "Cargo.lock looks empty; the check would prove nothing"
    assert [p for p in pkgs if AI_PACKAGES.match(p)] == []


def test_no_ai_sdk_in_the_console_build():
    pkgs = console_packages()
    assert "typescript" in pkgs, "console lock file looks wrong; the check would prove nothing"
    assert [p for p in pkgs if AI_PACKAGES.match(p)] == []


def test_no_ai_service_address_in_shipped_code():
    hits = []
    for rel in tracked_files():
        if not rel.startswith(RUNTIME_DIRS) or rel in AI_HOST_ALLOWED:
            continue
        try:
            text = (ROOT / rel).read_text()
        except UnicodeDecodeError:
            continue  # binary fixtures and the offline mirror tarball
        for n, line in enumerate(text.splitlines(), 1):
            if AI_HOSTS.search(line):
                hits.append(f"{rel}:{n}: {line.strip()[:100]}")
    assert hits == []


@pytest.mark.parametrize("pkg", ["anthropic", "async-openai", "@anthropic-ai/sdk", "ollama-rs", "openai"])
def test_ai_package_list_catches_known_sdks(pkg):
    assert AI_PACKAGES.match(pkg)


@pytest.mark.parametrize("pkg", ["aes-gcm", "aead", "rustls", "typescript", "airline", "openssl", "tokio"])
def test_ai_package_list_leaves_ordinary_crates_alone(pkg):
    assert not AI_PACKAGES.match(pkg)


# ---------- the written boundary (G-1 policy) ----------

def test_policy_has_the_data_boundary():
    text = POLICY.read_text()
    assert "## Data boundary" in text
    section = text.split("## Data boundary", 1)[1].split("\n## ", 1)[0]
    for needed in ("May go to an AI tool", "Never goes to an AI tool", "Keys", "PIN", "certificates",
                   "real operational data", "real sensor data", "throwaway", "generated at test time",
                   "air-gapped", "secret-scan.yml"):
        assert needed.lower() in section.lower(), f"data boundary section is missing: {needed}"
