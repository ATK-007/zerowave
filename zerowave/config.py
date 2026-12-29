"""ZeroWave configuration — env-backed settings, circuit breakers and allowlists.

All values are read from environment variables with sensible defaults so the
service runs out of the box.  Create a ``.env`` file (see ``.env.example``) to
override anything.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import List, Set


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "t"}


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(float(raw))
    except ValueError:
        return default


def _env_list(name: str, default: List[str]) -> List[str]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings:
    """Runtime settings backed by environment variables."""

    # ------------------------------------------------------------------ #
    # Operating mode
    # ------------------------------------------------------------------ #
    # When True, every enforcement action is logged only — nothing is
    # actually blocked or frozen.  Safe for threshold tuning on live traffic.
    SHADOW_MODE: bool = _env_bool("SHADOW_MODE", False)

    # ------------------------------------------------------------------ #
    # Authentication
    # ------------------------------------------------------------------ #
    # When true, API Key + JWT Bearer auth is required on mutating endpoints.
    AUTH_ENABLED: bool = _env_bool("AUTH_ENABLED", False)
    # Secret used to sign JWT access tokens.
    JWT_SECRET_KEY: str | None = os.environ.get("JWT_SECRET_KEY") or None

    # ------------------------------------------------------------------ #
    # Database / cache backends
    # ------------------------------------------------------------------ #
    # When set, ZeroWave uses PostgreSQL instead of SQLite.
    DATABASE_URL: str | None = os.environ.get("DATABASE_URL") or None
    # When set, ZeroWave uses Redis for velocity counters and pub/sub.
    # Falls back to in-memory counters when unset.
    REDIS_URL: str | None = os.environ.get("REDIS_URL") or None

    # ------------------------------------------------------------------ #
    # Blast-radius circuit breakers
    # ------------------------------------------------------------------ #
    # Maximum percentage of active sessions/accounts that may be auto-blocked.
    MAX_BLOCK_PCT: float = _env_float("MAX_BLOCK_PCT", 10.0)
    # Maximum number of accounts that may be auto-frozen at once.
    MAX_FREEZE_ACCOUNTS: int = _env_int("MAX_FREEZE_ACCOUNTS", 5)
    # TTL (seconds) for temporary block / freeze leases before auto-expiry.
    TTL_SECONDS: int = _env_int("TTL_SECONDS", 3600)
    # Reference count of active sessions used to compute block percentage.
    ACTIVE_SESSIONS: int = _env_int("ACTIVE_SESSIONS", 1000)

    # ------------------------------------------------------------------ #
    # Optional AI explainer
    # ------------------------------------------------------------------ #
    GROQ_API_KEY: str | None = os.environ.get("GROQ_API_KEY") or None

    # ------------------------------------------------------------------ #
    # Hard allowlists — never auto-blocked / auto-frozen
    # ------------------------------------------------------------------ #
    CBS_ALLOWLIST: List[str] = _env_list(
        "CBS_ALLOWLIST", ["cbs-01", "cbs-02", "core-bank", "cbs-core"]
    )
    PAYROLL_ALLOWLIST: List[str] = _env_list(
        "PAYROLL_ALLOWLIST", ["payroll-gw", "salary-gateway", "payroll-core"]
    )
    BREAK_GLASS_ALLOWLIST: List[str] = _env_list(
        "BREAK_GLASS_ALLOWLIST", ["break-glass-admin", "bg-admin-01", "emergency-admin"]
    )

    @property
    def allowlist(self) -> Set[str]:
        """Union of all allowlisted entities (lower-cased)."""
        return {
            e.lower()
            for e in (
                self.CBS_ALLOWLIST + self.PAYROLL_ALLOWLIST + self.BREAK_GLASS_ALLOWLIST
            )
        }

    def is_allowlisted(self, entity: str | None) -> bool:
        if not entity:
            return False
        return entity.strip().lower() in self.allowlist

    @classmethod
    def from_env(cls) -> "Settings":
        return cls()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings instance (re-reads env on cache miss only)."""
    return Settings.from_env()


def reset_settings() -> None:
    """Clear the cached settings (mainly for tests)."""
    get_settings.cache_clear()  # type: ignore[attr-defined]
