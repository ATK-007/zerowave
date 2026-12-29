"""Sliding-window velocity counters with Redis backend and in-memory fallback.

Tracks per-tenant, per-entity event rates for source_ip, asn, vendor_id,
and session_id.  Used by the scoring engine to detect ₹1 test bursts,
401/403 spikes, and endpoint probing without hitting the database on every
request.
"""

from __future__ import annotations

import time
from typing import Optional

from zerowave.storage import get_redis


class VelocityTracker:
    """Sliding-window event counter.

    Uses Redis sorted sets when REDIS_URL is set, falling back to an
    in-memory dict of timestamp lists.  Entries expire automatically
    after the configured window.
    """

    def __init__(self, tenant_id: str = "default") -> None:
        self.tenant_id = tenant_id
        self._redis = get_redis()
        self._memory: dict[str, list[float]] = {}

    # ------------------------------------------------------------------ #
    # Key helpers
    # ------------------------------------------------------------------ #
    def _key(self, entity_type: str, entity_value: Optional[str]) -> str:
        if not entity_value:
            entity_value = "null"
        return f"velocity:{self.tenant_id}:{entity_type}:{entity_value}"

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def record(
        self,
        entity_type: str,
        entity_value: Optional[str],
        timestamp: Optional[float] = None,
    ) -> None:
        """Record an event at ``timestamp`` (defaults to now)."""
        ts = timestamp if timestamp is not None else time.time()
        key = self._key(entity_type, entity_value)
        if self._redis and self._redis.is_available():
            try:
                self._redis._redis.zadd(key, {str(ts): ts})  # type: ignore[attr-defined]
                self._redis._redis.expire(key, 86400)  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - redis down
                self._memory.setdefault(key, []).append(ts)
        else:
            self._memory.setdefault(key, []).append(ts)

    def count(self, entity_type: str, entity_value: Optional[str], window_seconds: int) -> int:
        """Count events in the sliding window ending now."""
        key = self._key(entity_type, entity_value)
        cutoff = time.time() - window_seconds
        if self._redis and self._redis.is_available():
            try:
                return int(
                    self._redis._redis.zcount(key, cutoff, "+inf")  # type: ignore[attr-defined]
                )
            except Exception:  # pragma: no cover - redis down
                pass
        timestamps = self._memory.get(key, [])
        return sum(1 for t in timestamps if t > cutoff)

    def rate(self, entity_type: str, entity_value: Optional[str], window_seconds: int) -> float:
        """Events per second in the sliding window."""
        c = self.count(entity_type, entity_value, window_seconds)
        return c / max(window_seconds, 1)

    def cleanup(self, entity_type: str, entity_value: Optional[str], window_seconds: int) -> None:
        """Remove entries older than the window (in-memory only; Redis expires keys)."""
        key = self._key(entity_type, entity_value)
        cutoff = time.time() - window_seconds
        if self._redis and self._redis.is_available():
            try:
                self._redis._redis.zremrangebyscore(key, "-inf", cutoff)  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - redis down
                pass
        else:
            if key in self._memory:
                self._memory[key] = [t for t in self._memory[key] if t > cutoff]
                if not self._memory[key]:
                    del self._memory[key]


# Shared tracker instance per tenant (created lazily).
_trackers: dict[str, VelocityTracker] = {}


def get_velocity(tenant_id: str = "default") -> VelocityTracker:
    """Return a cached VelocityTracker for the tenant."""
    if tenant_id not in _trackers:
        _trackers[tenant_id] = VelocityTracker(tenant_id)
    return _trackers[tenant_id]
