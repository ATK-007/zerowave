"""PostgreSQL storage adapter — production backend when DATABASE_URL is set.

psycopg2 is imported lazily so the module can be imported without it
installed (it is only required when DATABASE_URL is configured).
"""

from __future__ import annotations

import json
import hashlib
import threading
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from zerowave.models import SOARStatus, TelemetryEvent
from zerowave.storage.base import AbstractStorage


class PostgreSQLStorage(AbstractStorage):
    """PostgreSQL 16 implementation of the storage interface."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._lock = threading.RLock()
        self._psycopg2 = self._import_psycopg2()

    # ------------------------------------------------------------------ #
    # Connection handling
    # ------------------------------------------------------------------ #
    @staticmethod
    def _import_psycopg2():
        try:
            import psycopg2  # type: ignore
            import psycopg2.extras  # type: ignore
            return psycopg2
        except ImportError as exc:  # pragma: no cover - optional dep
            raise ImportError(
                "psycopg2-binary is required when DATABASE_URL is set. "
                "Install with: pip install psycopg2-binary"
            ) from exc

    def _connect(self):
        # psycopg2 does not understand SQLAlchemy-style driver prefixes
        # (e.g. postgresql+psycopg2://).  Strip the driver part.
        dsn = self._database_url.replace("postgresql+psycopg2://", "postgresql://")
        conn = self._psycopg2.connect(dsn)
        conn.autocommit = False
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    # ------------------------------------------------------------------ #
    # Schema
    # ------------------------------------------------------------------ #
    def init_schema(self) -> None:
        """Create all tables if they do not yet exist."""
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS telemetry_events (
                        id SERIAL PRIMARY KEY,
                        event_id TEXT NOT NULL,
                        timestamp TIMESTAMPTZ NOT NULL,
                        source_ip TEXT NOT NULL,
                        user_id TEXT,
                        account_id TEXT,
                        endpoint TEXT NOT NULL,
                        status_code INTEGER NOT NULL,
                        amount REAL,
                        currency TEXT DEFAULT 'INR',
                        is_off_hours INTEGER NOT NULL DEFAULT 0,
                        is_admin_action INTEGER NOT NULL DEFAULT 0,
                        role_changed INTEGER NOT NULL DEFAULT 0,
                        asn TEXT,
                        vendor_id TEXT,
                        bot_signature TEXT,
                        failed_auth_count INTEGER NOT NULL DEFAULT 0,
                        approval_trail_present INTEGER NOT NULL DEFAULT 1,
                        reconciliation_match INTEGER NOT NULL DEFAULT 1,
                        session_id TEXT,
                        tier TEXT NOT NULL DEFAULT 'GREEN',
                        confidence_score REAL NOT NULL DEFAULT 0.0,
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        created_at TIMESTAMPTZ NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_telemetry_source_ip
                        ON telemetry_events(source_ip);
                    CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp
                        ON telemetry_events(timestamp);
                    CREATE INDEX IF NOT EXISTS idx_telemetry_event_id
                        ON telemetry_events(event_id);
                    CREATE INDEX IF NOT EXISTS idx_telemetry_tenant
                        ON telemetry_events(tenant_id);

                    CREATE TABLE IF NOT EXISTS active_leases (
                        id SERIAL PRIMARY KEY,
                        lease_id TEXT NOT NULL UNIQUE,
                        action_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        tier TEXT NOT NULL,
                        ttl_seconds INTEGER NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        expired INTEGER NOT NULL DEFAULT 0,
                        snapshot_id TEXT,
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        created_at TIMESTAMPTZ NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_leases_target ON active_leases(target);
                    CREATE INDEX IF NOT EXISTS idx_leases_expires ON active_leases(expires_at);
                    CREATE INDEX IF NOT EXISTS idx_leases_tenant ON active_leases(tenant_id);

                    CREATE TABLE IF NOT EXISTS soar_approvals (
                        id SERIAL PRIMARY KEY,
                        approval_id TEXT NOT NULL UNIQUE,
                        action_id TEXT NOT NULL,
                        action_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                        decision TEXT,
                        decided_by TEXT,
                        decided_at TIMESTAMPTZ,
                        snapshot_id TEXT,
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        created_at TIMESTAMPTZ NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_approvals_action ON soar_approvals(action_id);
                    CREATE INDEX IF NOT EXISTS idx_approvals_status ON soar_approvals(status);
                    CREATE INDEX IF NOT EXISTS idx_approvals_tenant ON soar_approvals(tenant_id);

                    CREATE TABLE IF NOT EXISTS snapshots (
                        id SERIAL PRIMARY KEY,
                        snapshot_id TEXT NOT NULL UNIQUE,
                        action_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        pre_state TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL,
                        rolled_back INTEGER NOT NULL DEFAULT 0,
                        tenant_id TEXT NOT NULL DEFAULT 'default'
                    );
                    CREATE INDEX IF NOT EXISTS idx_snapshots_id ON snapshots(snapshot_id);

                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id SERIAL PRIMARY KEY,
                        action TEXT NOT NULL,
                        actor TEXT,
                        target TEXT,
                        details TEXT,
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        prev_hash TEXT NOT NULL DEFAULT '',
                        entry_hash TEXT NOT NULL DEFAULT '',
                        created_at TIMESTAMPTZ NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
                    CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_logs(tenant_id);

                    CREATE TABLE IF NOT EXISTS api_keys (
                        id SERIAL PRIMARY KEY,
                        key_id TEXT NOT NULL UNIQUE,
                        key_hash TEXT NOT NULL,
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        role TEXT NOT NULL DEFAULT 'viewer',
                        active INTEGER NOT NULL DEFAULT 1,
                        created_at TIMESTAMPTZ NOT NULL,
                        last_used_at TIMESTAMPTZ
                    );
                    CREATE INDEX IF NOT EXISTS idx_api_keys_key_id ON api_keys(key_id);
                    CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # Telemetry
    # ------------------------------------------------------------------ #
    def insert_telemetry(
        self,
        event: TelemetryEvent,
        tier: str = "GREEN",
        confidence: float = 0.0,
        tenant_id: str = "default",
    ) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO telemetry_events
                    (event_id, timestamp, source_ip, user_id, account_id, endpoint,
                     status_code, amount, currency, is_off_hours, is_admin_action,
                     role_changed, asn, vendor_id, bot_signature, failed_auth_count,
                     approval_trail_present, reconciliation_match, session_id,
                     tier, confidence_score, tenant_id, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        event.event_id,
                        event.timestamp.isoformat(),
                        event.source_ip,
                        event.user_id,
                        event.account_id,
                        event.endpoint,
                        event.status_code,
                        event.amount,
                        event.currency,
                        int(event.is_off_hours),
                        int(event.is_admin_action),
                        int(event.role_changed),
                        event.asn,
                        event.vendor_id,
                        event.bot_signature,
                        event.failed_auth_count,
                        int(event.approval_trail_present),
                        int(event.reconciliation_match),
                        event.session_id,
                        tier,
                        confidence,
                        tenant_id,
                        self._now(),
                    ),
                )
                row = cur.fetchone()
                conn.commit()
                return row[0]
            finally:
                conn.close()

    def get_recent_telemetry(
        self,
        source_ip: Optional[str] = None,
        account_id: Optional[str] = None,
        window_seconds: int = 3600,
        limit: int = 500,
        tenant_id: str = "default",
    ) -> List[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                if source_ip is not None:
                    cur.execute(
                        """
                        SELECT * FROM telemetry_events
                        WHERE source_ip = %s
                          AND tenant_id = %s
                          AND timestamp >= NOW() - (%s || ' seconds')::interval
                        ORDER BY timestamp DESC
                        LIMIT %s
                        """,
                        (source_ip, tenant_id, f"-{window_seconds}", limit),
                    )
                elif account_id is not None:
                    cur.execute(
                        """
                        SELECT * FROM telemetry_events
                        WHERE account_id = %s
                          AND tenant_id = %s
                          AND timestamp >= NOW() - (%s || ' seconds')::interval
                        ORDER BY timestamp DESC
                        LIMIT %s
                        """,
                        (account_id, tenant_id, f"-{window_seconds}", limit),
                    )
                else:
                    cur.execute(
                        """
                        SELECT * FROM telemetry_events
                        WHERE tenant_id = %s
                          AND timestamp >= NOW() - (%s || ' seconds')::interval
                        ORDER BY timestamp DESC
                        LIMIT %s
                        """,
                        (tenant_id, f"-{window_seconds}", limit),
                    )
                columns = [desc[0] for desc in cur.description]
                return [dict(zip(columns, row, strict=False)) for row in cur.fetchall()]
            finally:
                conn.close()

    def count_events_last_window(self, window_seconds: int = 3600) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT COUNT(*) FROM telemetry_events WHERE timestamp >= NOW() - (%s || ' seconds')::interval",
                    (f"-{window_seconds}",),
                )
                return cur.fetchone()[0]
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # Active TTL leases
    # ------------------------------------------------------------------ #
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
        with self._lock:
            conn = self._connect()
            try:
                expires_at = (
                    datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
                ).isoformat()
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO active_leases
                    (lease_id, action_type, target, tier, ttl_seconds, expires_at, snapshot_id, tenant_id, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        lease_id,
                        action_type,
                        target,
                        tier,
                        ttl_seconds,
                        expires_at,
                        snapshot_id,
                        tenant_id,
                        self._now(),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_active_leases(self, tenant_id: str = "default") -> List[dict]:
        self._expire_leases_internal()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT * FROM active_leases
                    WHERE expired = 0 AND tenant_id = %s AND expires_at > NOW()
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                )
                columns = [desc[0] for desc in cur.description]
                return [dict(zip(columns, row, strict=False)) for row in cur.fetchall()]
            finally:
                conn.close()

    def count_active_freezes(self, tenant_id: str = "default") -> int:
        self._expire_leases_internal()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT COUNT(*) FROM active_leases
                    WHERE action_type = 'freeze_account' AND expired = 0
                      AND tenant_id = %s AND expires_at > NOW()
                    """,
                    (tenant_id,),
                )
                return cur.fetchone()[0]
            finally:
                conn.close()

    def count_active_blocks(self, tenant_id: str = "default") -> int:
        self._expire_leases_internal()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT COUNT(*) FROM active_leases
                    WHERE action_type IN ('rate_limit_ip', 'freeze_account')
                      AND expired = 0 AND tenant_id = %s AND expires_at > NOW()
                    """,
                    (tenant_id,),
                )
                return cur.fetchone()[0]
            finally:
                conn.close()

    def _expire_leases_internal(self) -> int:
        """Mark leases whose expires_at is in the past as expired."""
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE active_leases
                SET expired = 1
                WHERE expired = 0 AND expires_at <= NOW()
                """
            )
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()

    def expire_ttl_leases(self) -> int:
        """Public entry point: expire all leases past their TTL. Returns count expired."""
        with self._lock:
            conn = self._connect()
            try:
                return self._expire_leases_internal()
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # SOAR approvals
    # ------------------------------------------------------------------ #
    def insert_approval(self, approval: dict, tenant_id: str = "default") -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO soar_approvals
                    (approval_id, action_id, action_type, target, status, decision,
                     decided_by, decided_at, snapshot_id, tenant_id, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        approval["approval_id"],
                        approval["action_id"],
                        approval["action_type"],
                        approval["target"],
                        approval.get("status", SOARStatus.PENDING_APPROVAL.value),
                        approval.get("decision"),
                        approval.get("decided_by"),
                        approval.get("decided_at"),
                        approval.get("snapshot_id"),
                        tenant_id,
                        approval["created_at"],
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_approvals(self, tenant_id: str = "default") -> List[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT * FROM soar_approvals
                    WHERE tenant_id = %s
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                )
                columns = [desc[0] for desc in cur.description]
                return [dict(zip(columns, row, strict=False)) for row in cur.fetchall()]
            finally:
                conn.close()

    def decide_approval(
        self,
        approval_id: str,
        decision: str,
        decided_by: str,
        tenant_id: str = "default",
    ) -> bool:
        decided_at = self._now()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    UPDATE soar_approvals
                    SET decision = %s, decided_by = %s, decided_at = %s,
                        status = CASE WHEN %s = 'approve' THEN 'EXECUTED' ELSE 'REJECTED' END
                    WHERE approval_id = %s AND status = 'PENDING_APPROVAL' AND tenant_id = %s
                    """,
                    (decision, decided_by, decided_at, decision, approval_id, tenant_id),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def get_pending_approval_count(self, tenant_id: str = "default") -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT COUNT(*) FROM soar_approvals WHERE status = 'PENDING_APPROVAL' AND tenant_id = %s",
                    (tenant_id,),
                )
                return cur.fetchone()[0]
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # State snapshots
    # ------------------------------------------------------------------ #
    def insert_snapshot(
        self,
        snapshot_id: str,
        action_type: str,
        target: str,
        pre_state: dict,
        tenant_id: str = "default",
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO snapshots
                    (snapshot_id, action_type, target, pre_state, created_at, tenant_id, rolled_back)
                    VALUES (%s, %s, %s, %s, %s, %s, 0)
                    """,
                    (
                        snapshot_id,
                        action_type,
                        target,
                        json.dumps(pre_state, default=str),
                        self._now(),
                        tenant_id,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_snapshot(
        self, snapshot_id: str, tenant_id: str = "default"
    ) -> Optional[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM snapshots WHERE snapshot_id = %s AND tenant_id = %s",
                    (snapshot_id, tenant_id),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                columns = [desc[0] for desc in cur.description]
                return dict(zip(columns, row, strict=False))
            finally:
                conn.close()

    def mark_snapshot_rolled_back(
        self, snapshot_id: str, tenant_id: str = "default"
    ) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE snapshots SET rolled_back = 1 WHERE snapshot_id = %s AND tenant_id = %s",
                    (snapshot_id, tenant_id),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # Audit log (hash-chained)
    # ------------------------------------------------------------------ #
    def _compute_entry_hash(
        self,
        prev_hash: str,
        action: str,
        actor: Optional[str],
        target: Optional[str],
        details: Optional[dict],
        tenant_id: str,
        created_at: str,
    ) -> str:
        material = "|".join(
            [
                prev_hash,
                action,
                actor or "",
                target or "",
                json.dumps(details or {}, default=str, sort_keys=True),
                tenant_id,
                created_at,
            ]
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def insert_audit(
        self,
        action: str,
        actor: Optional[str] = None,
        target: Optional[str] = None,
        details: Optional[dict] = None,
        tenant_id: str = "default",
    ) -> None:
        """Append a hash-chained audit log entry."""
        created_at = self._now()
        last = self.get_last_audit_entry(tenant_id=tenant_id)
        prev_hash = last.get("entry_hash", "") if last else ""
        entry_hash = self._compute_entry_hash(
            prev_hash, action, actor, target, details, tenant_id, created_at
        )
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO audit_logs
                    (action, actor, target, details, tenant_id, prev_hash, entry_hash, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        action,
                        actor,
                        target,
                        json.dumps(details or {}, default=str),
                        tenant_id,
                        prev_hash,
                        entry_hash,
                        created_at,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_last_audit_entry(self, tenant_id: str = "default") -> Optional[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE tenant_id = %s
                    ORDER BY created_at DESC, id DESC
                    LIMIT 1
                    """,
                    (tenant_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                columns = [desc[0] for desc in cur.description]
                return dict(zip(columns, row, strict=False))
            finally:
                conn.close()

    def list_audit(self, tenant_id: str = "default", limit: int = 1000) -> List[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE tenant_id = %s
                    ORDER BY created_at DESC, id DESC
                    LIMIT %s
                    """,
                    (tenant_id, limit),
                )
                columns = [desc[0] for desc in cur.description]
                return [dict(zip(columns, row, strict=False)) for row in cur.fetchall()]
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # API keys
    # ------------------------------------------------------------------ #
    def insert_api_key(
        self,
        key_id: str,
        key_hash: str,
        tenant_id: str = "default",
        role: str = "viewer",
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO api_keys
                    (key_id, key_hash, tenant_id, role, active, created_at)
                    VALUES (%s, %s, %s, %s, 1, %s)
                    """,
                    (key_id, key_hash, tenant_id, role, self._now()),
                )
                conn.commit()
            finally:
                conn.close()

    def get_api_key_by_hash(self, key_hash: str) -> Optional[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM api_keys WHERE key_hash = %s AND active = 1",
                    (key_hash,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                columns = [desc[0] for desc in cur.description]
                return dict(zip(columns, row, strict=False))
            finally:
                conn.close()

    def list_api_keys(self, tenant_id: str = "default") -> List[dict]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT key_id, tenant_id, role, active, created_at, last_used_at
                    FROM api_keys WHERE tenant_id = %s
                    ORDER BY created_at DESC
                    """,
                    (tenant_id,),
                )
                columns = [desc[0] for desc in cur.description]
                return [dict(zip(columns, row, strict=False)) for row in cur.fetchall()]
            finally:
                conn.close()

    def deactivate_api_key(self, key_id: str, tenant_id: str = "default") -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE api_keys SET active = 0 WHERE key_id = %s AND tenant_id = %s",
                    (key_id, tenant_id),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def update_api_key_last_used(self, key_id: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE api_keys SET last_used_at = %s WHERE key_id = %s",
                    (self._now(), key_id),
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------ #
    # Stats
    # ------------------------------------------------------------------ #
    def get_stats(self, tenant_id: str = "default") -> dict:
        self.expire_ttl_leases()
        active_leases = self.get_active_leases(tenant_id=tenant_id)
        active_freezes = self.count_active_freezes(tenant_id=tenant_id)
        pending = self.get_pending_approval_count(tenant_id=tenant_id)
        return {
            "active_leases": len(active_leases),
            "active_freezes": active_freezes,
            "pending_approvals": pending,
        }
