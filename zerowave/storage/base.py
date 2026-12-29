"""Abstract storage adapter for ZeroWave state.

All adapters implement the same interface so the rest of the application
does not need to know whether data lives in SQLite or PostgreSQL.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional


class AbstractStorage(ABC):
    """Interface for ZeroWave persistence backends."""

    # ------------------------------------------------------------------ #
    # Schema
    # ------------------------------------------------------------------ #
    @abstractmethod
    def init_schema(self) -> None:
        """Create all tables if they do not yet exist."""

    # ------------------------------------------------------------------ #
    # Telemetry
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_telemetry(
        self,
        event,
        tier: str = "GREEN",
        confidence: float = 0.0,
        tenant_id: str = "default",
    ) -> int:
        """Insert a scored telemetry event. Returns the row id."""

    @abstractmethod
    def get_recent_telemetry(
        self,
        source_ip: Optional[str] = None,
        account_id: Optional[str] = None,
        window_seconds: int = 3600,
        limit: int = 500,
        tenant_id: str = "default",
    ) -> List[dict]:
        """Return recent telemetry rows, optionally filtered by source/account."""

    @abstractmethod
    def count_events_last_window(self, window_seconds: int = 3600) -> int:
        """Count telemetry events in the last window."""

    # ------------------------------------------------------------------ #
    # Active TTL leases (blocks / freezes)
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_lease(
        self,
        lease_id: str,
        action_type: str,
        target: str,
        tier: str,
        ttl_seconds: int,
        snapshot_id: Optional[str] = None,
        tenant_id: str = "default",
    ) -> None:
        """Insert a TTL lease for a block or freeze action."""

    @abstractmethod
    def get_active_leases(self, tenant_id: str = "default") -> List[dict]:
        """Return leases that have not expired."""

    @abstractmethod
    def count_active_freezes(self, tenant_id: str = "default") -> int:
        """Count active freeze_account leases."""

    @abstractmethod
    def count_active_blocks(self, tenant_id: str = "default") -> int:
        """Count active rate_limit_ip + freeze_account leases."""

    @abstractmethod
    def expire_ttl_leases(self) -> int:
        """Mark leases past their TTL as expired. Returns count expired."""

    # ------------------------------------------------------------------ #
    # SOAR approvals (human-in-the-loop staging)
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_approval(self, approval: dict, tenant_id: str = "default") -> None:
        """Insert a staged approval record."""

    @abstractmethod
    def get_approvals(self, tenant_id: str = "default") -> List[dict]:
        """Return all approval records."""

    @abstractmethod
    def decide_approval(
        self, approval_id: str, decision: str, decided_by: str, tenant_id: str = "default"
    ) -> bool:
        """Approve or reject a pending approval. Returns True if a row was updated."""

    @abstractmethod
    def get_pending_approval_count(self, tenant_id: str = "default") -> int:
        """Count approvals still pending."""

    # ------------------------------------------------------------------ #
    # State snapshots (for rollback)
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_snapshot(
        self,
        snapshot_id: str,
        action_type: str,
        target: str,
        pre_state: dict,
        tenant_id: str = "default",
    ) -> None:
        """Save a pre-action state snapshot."""

    @abstractmethod
    def get_snapshot(self, snapshot_id: str, tenant_id: str = "default") -> Optional[dict]:
        """Return a snapshot by id, or None."""

    @abstractmethod
    def mark_snapshot_rolled_back(self, snapshot_id: str, tenant_id: str = "default") -> bool:
        """Mark a snapshot as rolled back. Returns True if a row was updated."""

    # ------------------------------------------------------------------ #
    # Audit log
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_audit(
        self,
        action: str,
        actor: Optional[str] = None,
        target: Optional[str] = None,
        details: Optional[dict] = None,
        tenant_id: str = "default",
    ) -> None:
        """Append an audit log entry (hash-chained)."""

    @abstractmethod
    def get_last_audit_entry(self, tenant_id: str = "default") -> Optional[dict]:
        """Return the most recent audit entry for hash-chaining."""

    @abstractmethod
    def list_audit(self, tenant_id: str = "default", limit: int = 1000) -> List[dict]:
        """Return audit entries for a tenant, newest first."""

    # ------------------------------------------------------------------ #
    # API keys
    # ------------------------------------------------------------------ #
    @abstractmethod
    def insert_api_key(
        self,
        key_id: str,
        key_hash: str,
        tenant_id: str = "default",
        role: str = "viewer",
    ) -> None:
        """Insert a new API key record."""

    @abstractmethod
    def get_api_key_by_hash(self, key_hash: str) -> Optional[dict]:
        """Return an API key record by its hash, or None."""

    @abstractmethod
    def list_api_keys(self, tenant_id: str = "default") -> List[dict]:
        """List all API keys for a tenant."""

    @abstractmethod
    def deactivate_api_key(self, key_id: str, tenant_id: str = "default") -> bool:
        """Deactivate an API key. Returns True if a row was updated."""

    @abstractmethod
    def update_api_key_last_used(self, key_id: str) -> None:
        """Update the last_used_at timestamp for an API key."""

    # ------------------------------------------------------------------ #
    # Stats (for /status)
    # ------------------------------------------------------------------ #
    @abstractmethod
    def get_stats(self, tenant_id: str = "default") -> dict:
        """Return service stats for the /status endpoint."""
