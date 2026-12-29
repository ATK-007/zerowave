"""Backward-compatible facade over the storage adapter.

Existing code imports from ``zerowave.db`` directly; this module re-exports
everything from the active storage adapter (SQLite by default, PostgreSQL
when ``DATABASE_URL`` is set) so those imports keep working unchanged.
"""

from __future__ import annotations

from typing import List, Optional

from zerowave.models import (
    AlarmTier,
    Decision,
    SOARAction,
    SOARStatus,
    TelemetryEvent,
)
from zerowave.storage import get_storage, reset_storage

_storage = get_storage()


def reset_storage_cache() -> None:
    """Clear the cached storage adapter and rebind module-level aliases."""
    global _storage
    reset_storage()
    _storage = get_storage()


# Re-export for backward compatibility
init_schema = _storage.init_schema
insert_telemetry = _storage.insert_telemetry
get_recent_telemetry = _storage.get_recent_telemetry
count_events_last_window = _storage.count_events_last_window
insert_lease = _storage.insert_lease
get_active_leases = _storage.get_active_leases
count_active_freezes = _storage.count_active_freezes
count_active_blocks = _storage.count_active_blocks
expire_ttl_leases = _storage.expire_ttl_leases
insert_approval = _storage.insert_approval
get_approvals = _storage.get_approvals
decide_approval = _storage.decide_approval
get_pending_approval_count = _storage.get_pending_approval_count
insert_snapshot = _storage.insert_snapshot
get_snapshot = _storage.get_snapshot
mark_snapshot_rolled_back = _storage.mark_snapshot_rolled_back
insert_audit = _storage.insert_audit
get_stats = _storage.get_stats

# DB_PATH is kept for direct import by guardrails.rollback which uses it.
from zerowave.storage.sqlite import DB_PATH, _connect  # noqa: E402

__all__ = [
    "DB_PATH",
    "_connect",
    "init_schema",
    "insert_telemetry",
    "get_recent_telemetry",
    "count_events_last_window",
    "insert_lease",
    "get_active_leases",
    "count_active_freezes",
    "count_active_blocks",
    "expire_ttl_leases",
    "insert_approval",
    "get_approvals",
    "decide_approval",
    "get_pending_approval_count",
    "insert_snapshot",
    "get_snapshot",
    "mark_snapshot_rolled_back",
    "insert_audit",
    "get_stats",
    "reset_storage_cache",
]
