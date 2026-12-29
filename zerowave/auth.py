"""Authentication, API keys, and role-based access control.

Default ``AUTH_ENABLED=false`` for instant local demos.  Set ``true`` in
production to require API Key + JWT Bearer auth on mutating endpoints.

Roles:
  viewer  — read status, alarms, approvals, metrics
  analyst — ingest telemetry, approve/reject staged actions, run rollbacks
  admin   — toggle shadow mode, manage allowlists, issue API keys

JWT and API-key validation are implemented with the standard library only
(hmac + hashlib + base64) so there are no extra third-party dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Optional

from zerowave.config import get_settings

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

# Role hierarchy: each role can do everything the roles below it can.
_ROLE_SCOPES = {
    "viewer": {"read"},
    "analyst": {"read", "ingest", "approve", "rollback"},
    "admin": {"read", "ingest", "approve", "rollback", "admin"},
}


def _secret_key() -> str:
    """Return the JWT signing secret.  Dev fallback is intentional."""
    settings = get_settings()
    for attr in ("JWT_SECRET_KEY", "SECRET_KEY"):
        val = getattr(settings, attr, None)
        if val:
            return val
    return "zerowave-dev-secret-change-me"


# --------------------------------------------------------------------------- #
# JWT (standard-library implementation)
# --------------------------------------------------------------------------- #
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(data: dict, expires_delta_minutes: Optional[int] = None) -> str:
    """Create a JWT access token."""
    header = _b64url(json.dumps({"alg": ALGORITHM, "typ": "JWT"}, separators=(",", ":")).encode())
    payload = data.copy()
    expire = time.time() + (expires_delta_minutes or ACCESS_TOKEN_EXPIRE_MINUTES) * 60
    payload.update({"exp": expire})
    payload_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload_b64}".encode()
    signature = hmac.new(_secret_key().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{signing_input.decode()}.{_b64url(signature)}"


def decode_access_token(token: str) -> Optional[dict]:
    """Decode and validate a JWT. Returns payload dict or None."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode()
        expected = hmac.new(
            _secret_key().encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        actual = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected, actual):
            return None
        payload = json.loads(_b64url_decode(payload_b64))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# API key hashing
# --------------------------------------------------------------------------- #
def hash_api_key(api_key: str) -> str:
    """SHA-256 hash of an API key for storage."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def generate_api_key() -> str:
    """Generate a new random API key (plaintext, shown once to admin)."""
    return f"zk-{secrets.token_urlsafe(32)}"


# --------------------------------------------------------------------------- #
# Role checks
# --------------------------------------------------------------------------- #
def role_allows(role: str, required: str) -> bool:
    """Return True if ``role`` has the ``required`` permission."""
    return required in _ROLE_SCOPES.get(role, set())


# --------------------------------------------------------------------------- #
# Settings shim
# --------------------------------------------------------------------------- #
def is_auth_enabled() -> bool:
    try:
        return bool(get_settings().AUTH_ENABLED)
    except AttributeError:
        return False
