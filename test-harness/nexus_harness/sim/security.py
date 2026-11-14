"""Zero-trust security model for Section 4.4 (and FR-3.2, FR-3.3).

Containment sequence from the blueprint, in order: revoke the offender's short-lived tokens,
micro-segment the offending host, snapshot volatile memory, and send a P1 alert to Security
Operations and ATC Shift Supervisors. The audit log is WORM: append-only, hash-chained.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .simulator import Simulator

CA_NAME = "NEXUS-CA"
CONTAINMENT_AUDIENCE = ("Security Operations", "ATC Shift Supervisors")


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    not_after_ms: int


@dataclass
class Token:
    token_id: str
    principal: str
    device: str
    issued_ms: int
    revoked: bool = False


class WormLog:
    """Write-once audit log. Each entry carries the hash of the one before it."""

    def __init__(self) -> None:
        self._entries: list[tuple[str, str]] = []      # (canonical json, chained hash)

    def append(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        prev = self._entries[-1][1] if self._entries else "0" * 96
        self._entries.append((body, hashlib.sha384((prev + body).encode()).hexdigest()))

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[dict[str, Any]]:
        return [json.loads(b) for b, _ in self._entries]

    def try_edit(self, index: int, payload: dict[str, Any]) -> bool:
        """The API offers no way to rewrite an entry; every attempt is refused."""
        return False

    def verify(self) -> bool:
        prev = "0" * 96
        for body, h in self._entries:
            if hashlib.sha384((prev + body).encode()).hexdigest() != h:
                return False
            prev = h
        return True


@dataclass
class SecurityModel:
    sim: "Simulator"
    tokens: dict[str, Token] = field(default_factory=dict)
    segmented: set[str] = field(default_factory=set)
    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    worm: WormLog = field(default_factory=WormLog)
    _n: int = 0

    @property
    def hosts(self) -> list[str]:
        s = self.sim
        return [s.edge_a.name, s.edge_b.name, "CORE-REGION-1", "CORE-REGION-2"]

    # ---------------------------------------------------------------- certificates (mTLS)
    def issue_cert(self, subject: str, valid_ms: int = 86_400_000, issuer: str = CA_NAME) -> Certificate:
        return Certificate(subject, issuer, self.sim.now + valid_ms)

    def connect(self, cert: Certificate) -> bool:
        reasons = []
        if cert.issuer != CA_NAME:
            reasons.append("UNTRUSTED_ISSUER")
        if self.sim.now > cert.not_after_ms:
            reasons.append("CERT_EXPIRED")
        if not reasons:
            return True
        self.sim.log.emit(self.sim.now, cert.subject, "mtls_refused", reasons=reasons)
        self.contain(host=cert.subject, principal=f"node:{cert.subject}",
                     indicators=["INVALID_MTLS_CERT", *reasons], action="MTLS_HANDSHAKE")
        return False

    # ---------------------------------------------------------------- tokens (FR-3.2)
    def issue_token(self, principal: str, device: str = "TPM-SIM-0001") -> str:
        self._n += 1
        tid = f"tok-{self._n:05d}"
        self.tokens[tid] = Token(tid, principal, device, self.sim.now)
        return tid

    def request(self, token_id: str, posture_ok: bool = True, service: str = "track-api") -> str:
        tok = self.tokens.get(token_id)
        ttl_ms = self.sim.cfg["security"]["token_ttl_minutes"] * 60_000
        reasons = []
        if tok is None or tok.revoked:
            reasons.append("TOKEN_REVOKED")
        elif self.sim.now - tok.issued_ms > ttl_ms:
            reasons.append("TOKEN_EXPIRED")
        if not posture_ok:
            reasons.append("DEVICE_POSTURE_FAILED")
        principal = tok.principal if tok else "unknown"
        if not reasons:
            self.sim._audit(principal, "API_CALL", service, "ALLOW", [], "NONE")
            return "ALLOW"
        self.sim._audit(principal, "API_CALL", service, "QUARANTINE", reasons, "SESSION_QUARANTINED")
        self.sim.log.emit(self.sim.now, service, "session_quarantined", principal=principal, reasons=reasons)
        return "QUARANTINE"

    # ---------------------------------------------------------------- binaries (FR-3.3)
    def run_binary(self, host: str, signed: bool, principal: str = "svc:deploy") -> bool:
        if signed:
            return True
        self.sim.log.emit(self.sim.now, host, "binary_blocked", signed=False)
        self.contain(host=host, principal=principal, indicators=["UNSIGNED_BINARY"], action="EXEC")
        return False

    # ---------------------------------------------------------------- containment (4.4)
    def contain(self, host: str, principal: str, indicators: list[str], action: str) -> None:
        s = self.sim
        revoked = [t.token_id for t in self.tokens.values() if t.principal == principal and not t.revoked]
        for tid in revoked:
            self.tokens[tid].revoked = True
        self.segmented.add(host)
        digest = hashlib.sha384(f"{host}:{s.now}".encode()).hexdigest()
        self.snapshots[host] = {"host": host, "t_ms": s.now, "complete": True, "sha384": digest}
        s._audit(principal, action, host, "QUARANTINE", indicators,
                 f"tokens revoked ({len(revoked)}); host micro-segmented; memory snapshot {digest[:12]}")
        s.raise_alert("P1", f"Security containment on {host}: {', '.join(indicators)}",
                      audience=CONTAINMENT_AUDIENCE)
        s.log.emit(s.now, host, "contained", revoked_tokens=revoked, indicators=indicators)
        if host == s.vip_owner.name:
            s._detect_failure("SECURITY_QUARANTINE")      # a quarantined primary hands over (4.2)

    def probe(self, src: str, dst: str) -> bool:
        return src not in self.segmented and dst not in self.segmented
