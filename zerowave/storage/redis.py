"""Redis client wrapper — used for velocity counters and pub/sub.

Only instantiated when REDIS_URL is set.  Falls back gracefully when Redis
is unavailable or the redis package is not installed.
"""

from __future__ import annotations

from typing import Optional


class RedisClient:
    """Thin wrapper around the redis-py client with safe no-op fallback."""

    def __init__(self, redis_url: str) -> None:
        self._redis = self._import_redis(redis_url)
        self._available = self._redis is not None

    @staticmethod
    def _import_redis(redis_url: str):
        try:
            import redis  # type: ignore

            return redis.Redis.from_url(redis_url, decode_responses=True)
        except ImportError:  # pragma: no cover - optional dep
            return None

    def is_available(self) -> bool:
        return self._available and self._redis is not None

    def get(self, key: str) -> Optional[str]:
        if not self._available:
            return None
        try:
            return self._redis.get(key)  # type: ignore[union-attr]
        except Exception:  # pragma: no cover - redis down
            return None

    def set(self, key: str, value: str, ex: Optional[int] = None) -> bool:
        if not self._available:
            return False
        try:
            self._redis.set(key, value, ex=ex)  # type: ignore[union-attr]
            return True
        except Exception:  # pragma: no cover - redis down
            return False

    def incr(self, key: str, ex: Optional[int] = None) -> int:
        if not self._available:
            return 0
        try:
            pipe = self._redis.pipeline()  # type: ignore[union-attr]
            pipe.incr(key)
            if ex is not None:
                pipe.expire(key, ex)
            results = pipe.execute()
            return int(results[0])
        except Exception:  # pragma: no cover - redis down
            return 0

    def publish(self, channel: str, message: str) -> bool:
        if not self._available:
            return False
        try:
            self._redis.publish(channel, message)  # type: ignore[union-attr]
            return True
        except Exception:  # pragma: no cover - redis down
            return False

    def subscribe(self, channel: str):
        """Return a pubsub object subscribed to the channel, or None."""
        if not self._available:
            return None
        try:
            pubsub = self._redis.pubsub()  # type: ignore[union-attr]
            pubsub.subscribe(channel)
            return pubsub
        except Exception:  # pragma: no cover - redis down
            return None
