"""Storage adapter factory.

Defaults to SQLite (zero-friction local runs and pytest).  Automatically
switches to PostgreSQL when ``DATABASE_URL`` is set and to Redis when
``REDIS_URL`` is set.

Usage::

    from zerowave.storage import get_storage, get_redis
    storage = get_storage()          # SQLiteStorage or PostgreSQLStorage
    redis = get_redis()              # Redis client or None
"""

from __future__ import annotations

from functools import lru_cache
from typing import Optional

from zerowave.config import get_settings


class _StorageNotConfigured(RuntimeError):
    pass


@lru_cache(maxsize=1)
def get_storage():
    """Return the active storage adapter (cached per process)."""
    database_url = get_settings().DATABASE_URL
    if database_url:
        from zerowave.storage.postgres import PostgreSQLStorage

        return PostgreSQLStorage(database_url)
    from zerowave.storage.sqlite import SQLiteStorage

    return SQLiteStorage()


@lru_cache(maxsize=1)
def get_redis() -> Optional[object]:
    """Return a Redis client when ``REDIS_URL`` is set, else None."""
    redis_url = get_settings().REDIS_URL
    if not redis_url:
        return None
    try:
        import redis  # type: ignore

        return redis.Redis.from_url(redis_url, decode_responses=True)
    except ImportError:  # pragma: no cover - redis optional dep
        return None


def reset_storage() -> None:
    """Clear the cached storage adapters (mainly for tests)."""
    get_storage.cache_clear()  # type: ignore[attr-defined]
    get_redis.cache_clear()  # type: ignore[attr-defined]
