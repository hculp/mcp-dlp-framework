"""Lightweight HMAC-SHA256 Non-Human Identity (NHI) tokens (G5).

Aligned with NIST CAISI AI Agent Standards Initiative [14], OWASP ASI03 [12],
and ETDI [34]: replaces spoofable plain string headers (`X-Agent-Id`) with
short-lived, cryptographically signed workload identity tokens binding
`(agent_id, session_id, model_name, exp)` without requiring external libraries
or cloud IdP connectivity (preserving DIL / air-gapped enclave deployability).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from mcp_dlp.models import Finding, FindingCategory


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


@dataclass(frozen=True)
class VerifiedIdentity:
    """Claims verified from a signed NHI agent token."""

    agent_id: str
    session_id: str
    model_name: str
    issued_at: int
    expires_at: int


class AgentIdentityAuthority:
    """Issues and verifies short-lived HMAC-SHA256 tokens for agent harnesses."""

    def __init__(self, secret_key: bytes | str | None = None, default_ttl_seconds: int = 300) -> None:
        if secret_key is None:
            self._secret = secrets.token_bytes(32)
        elif isinstance(secret_key, str):
            self._secret = secret_key.encode("utf-8")
        else:
            self._secret = secret_key
        self.default_ttl_seconds = default_ttl_seconds

    def issue_token(
        self,
        *,
        agent_id: str,
        session_id: str,
        model_name: str = "unknown-model",
        ttl_seconds: int | None = None,
    ) -> str:
        """Mint a compact JWT-like signed token: `<b64url(payload)>.<b64url(hmac_sha256)>`."""
        now = int(time.time())
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        payload = {
            "sub": agent_id,
            "sid": session_id,
            "mdl": model_name,
            "iat": now,
            "exp": now + ttl,
        }
        payload_b64 = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def verify_token(
        self,
        token: str,
        *,
        expected_agent_id: str | None = None,
        expected_session_id: str | None = None,
        now: int | None = None,
    ) -> tuple[VerifiedIdentity | None, Finding | None]:
        """Verify token signature, expiration, and optional claim binding."""
        if not token or "." not in token:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_MISSING_TOKEN",
                description="Missing or malformed cryptographic Non-Human Identity (NHI) token",
            )

        parts = token.split(".")
        if len(parts) != 2:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_INVALID_TOKEN",
                description="Malformed NHI token structure",
            )

        payload_b64, sig_b64 = parts
        expected_sig = _b64url_encode(
            hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_INVALID_SIGNATURE",
                description="NHI token signature verification failed (possible spoofing/tampering)",
            )

        try:
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            identity = VerifiedIdentity(
                agent_id=str(claims["sub"]),
                session_id=str(claims["sid"]),
                model_name=str(claims.get("mdl", "unknown-model")),
                issued_at=int(claims["iat"]),
                expires_at=int(claims["exp"]),
            )
        except Exception as exc:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_INVALID_CLAIMS",
                description=f"Unable to parse NHI token claims: {exc}",
            )

        current_time = int(time.time()) if now is None else now
        if current_time > identity.expires_at:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_TOKEN_EXPIRED",
                description="NHI token has expired",
                metadata={"agent_id": identity.agent_id, "exp": identity.expires_at},
            )

        if expected_agent_id and identity.agent_id != expected_agent_id:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_IDENTITY_MISMATCH",
                description=(
                    f"Claimed agent_id '{expected_agent_id}' does not match "
                    f"signed NHI subject '{identity.agent_id}'"
                ),
            )

        if expected_session_id and identity.session_id != expected_session_id:
            return None, Finding(
                category=FindingCategory.IDENTITY_SPOOFING,
                rule_id="NHI_SESSION_MISMATCH",
                description=(
                    f"Claimed session_id '{expected_session_id}' does not match "
                    f"signed NHI session '{identity.session_id}'"
                ),
            )

        return identity, None
