"""The five ZeroWave safety guardrails.

1. Shadow mode            — log-only, no enforcement
2. Blast-radius circuit breakers — MAX_BLOCK_PCT / MAX_FREEZE_ACCOUNTS
3. Hard allowlists        — CBS, payroll, break-glass are never auto-acted on
4. Correlated confidence gating  — ORANGE/RED need correlated signals
5. Pre-action snapshot + TTL expiry + 1-click rollback/undo
"""

from __future__ import annotations

from typing import Optional

from zerowave.config import get_settings
from zerowave.db import (
    count_active_blocks,
    count_active_freezes,
    expire_ttl_leases,
    get_active_leases,
    insert_lease,
    insert_snapshot,
)
from zerowave.models import AlarmTier, SOARAction, SOARStatus


class GuardrailResult:
    """Outcome of evaluating a proposed SOAR action against the guardrails."""

    def __init__(
        self,
        *,
        allowed: bool,
        reason: str,
        shadow_mode: bool,
        enforced: bool,
        snapshot_id: Optional[str] = None,
        lease_id: Optional[str] = None,
    ) -> None:
        self.allowed = allowed
        self.reason = reason
        self.shadow_mode = shadow_mode
        self.enforced = enforced
        self.snapshot_id = snapshot_id
        self.lease_id = lease_id


def snapshot_entity(action_type: str, target: str, pre_state: dict) -> str:
    """Save a pre-action state snapshot and return its snapshot_id."""
    import uuid

    snapshot_id = f"snap-{uuid.uuid4().hex[:12]}"
    insert_snapshot(snapshot_id, action_type, target, pre_state)
    return snapshot_id


def is_shadow_mode() -> bool:
    return get_settings().SHADOW_MODE


def is_allowlisted(entity: Optional[str]) -> bool:
    return get_settings().is_allowlisted(entity)


def circuit_breaker_ok(*, action_type: str) -> tuple[bool, str]:
    """Return (ok, reason).  Checks blast-radius limits before any action."""
    settings = get_settings()
    active_blocks = count_active_blocks()
    active_freezes = count_active_freezes()

    block_pct = (active_blocks / max(settings.ACTIVE_SESSIONS, 1)) * 100.0

    if action_type in ("rate_limit_ip", "freeze_account"):
        if block_pct >= settings.MAX_BLOCK_PCT:
            return (
                False,
                f"circuit breaker tripped: block pct {block_pct:.1f}% >= MAX_BLOCK_PCT {settings.MAX_BLOCK_PCT}%",
            )
    if action_type == "freeze_account":
        if active_freezes >= settings.MAX_FREEZE_ACCOUNTS:
            return (
                False,
                f"circuit breaker tripped: active freezes {active_freezes} >= MAX_FREEZE_ACCOUNTS {settings.MAX_FREEZE_ACCOUNTS}",
            )

    return True, "within blast-radius limits"


def confidence_gate_ok(tier: AlarmTier, correlated_count: int) -> tuple[bool, str]:
    """Guardrail 4: ORANGE/RED require correlated signals."""
    if tier in (AlarmTier.ORANGE, AlarmTier.RED) and correlated_count < 2:
        return (
            False,
            f"confidence gate: tier {tier.value} requires >= 2 correlated signals (have {correlated_count})",
        )
    return True, "confidence gate satisfied"


def evaluate_low_risk_action(
    action: SOARAction,
    *,
    pre_state: dict,
) -> GuardrailResult:
    """Evaluate a low-risk playbook (rate_limit_ip / increase_logging).

    Auto-executes only when NOT in shadow mode and within the circuit breaker.
    Otherwise logs-only / staged.
    """
    settings = get_settings()
    shadow = settings.SHADOW_MODE

    if shadow:
        return GuardrailResult(
            allowed=False,
            reason="shadow mode: action logged only, not enforced",
            shadow_mode=True,
            enforced=False,
        )

    ok, reason = circuit_breaker_ok(action_type=action.action_type)
    if not ok:
        return GuardrailResult(
            allowed=False,
            reason=reason,
            shadow_mode=False,
            enforced=False,
        )

    # Not allowlisted (low-risk actions target IPs mostly, but still check).
    if is_allowlisted(action.target):
        return GuardrailResult(
            allowed=False,
            reason=f"allowlisted entity {action.target} is protected from auto-action",
            shadow_mode=False,
            enforced=False,
        )

    # Snapshot + TTL lease (guardrail 5)
    snapshot_id = snapshot_entity(action.action_type, action.target, pre_state)
    import uuid

    lease_id = f"lease-{uuid.uuid4().hex[:12]}"
    insert_lease(
        lease_id=lease_id,
        action_type=action.action_type,
        target=action.target,
        tier=action.tier.value,
        ttl_seconds=settings.TTL_SECONDS,
        snapshot_id=snapshot_id,
    )
    return GuardrailResult(
        allowed=True,
        reason="auto-executed within blast-radius limits",
        shadow_mode=False,
        enforced=True,
        snapshot_id=snapshot_id,
        lease_id=lease_id,
    )


def evaluate_high_risk_action(
    action: SOARAction,
    *,
    pre_state: dict,
) -> GuardrailResult:
    """Evaluate a high-risk playbook (freeze_account / revoke_admin_role).

    Always staged as PENDING_APPROVAL (human-in-the-loop).  Never auto-executed,
    even outside shadow mode, unless an operator later approves via the API.
    """
    settings = get_settings()
    shadow = settings.SHADOW_MODE

    # Allowlist check — protected entities can never be frozen/revoked.
    if is_allowlisted(action.target):
        return GuardrailResult(
            allowed=False,
            reason=f"allowlisted entity {action.target} is protected from high-risk action",
            shadow_mode=shadow,
            enforced=False,
        )

    # Snapshot always captured so a later approval has a rollback point.
    snapshot_id = snapshot_entity(action.action_type, action.target, pre_state)

    action.status = SOARStatus.PENDING_APPROVAL
    action.snapshot_id = snapshot_id
    return GuardrailResult(
        allowed=True,
        reason="staged for human approval (high-risk playbook)",
        shadow_mode=shadow,
        enforced=False,
        snapshot_id=snapshot_id,
    )


def execute_approved_action(action: SOARAction) -> GuardrailResult:
    """Execute a previously-approved high-risk action (create TTL lease)."""
    settings = get_settings()
    ok, reason = circuit_breaker_ok(action_type=action.action_type)
    if not ok:
        return GuardrailResult(
            allowed=False,
            reason=reason,
            shadow_mode=settings.SHADOW_MODE,
            enforced=False,
            snapshot_id=action.snapshot_id,
        )

    import uuid

    lease_id = f"lease-{uuid.uuid4().hex[:12]}"
    insert_lease(
        lease_id=lease_id,
        action_type=action.action_type,
        target=action.target,
        tier=action.tier.value,
        ttl_seconds=settings.TTL_SECONDS,
        snapshot_id=action.snapshot_id,
    )
    action.status = SOARStatus.EXECUTED
    return GuardrailResult(
        allowed=True,
        reason="approved action executed",
        shadow_mode=settings.SHADOW_MODE,
        enforced=True,
        snapshot_id=action.snapshot_id,
        lease_id=lease_id,
    )


def rollback(snapshot_id: str) -> tuple[bool, int, str]:
    """1-click rollback: mark lease(s) tied to a snapshot as rolled-back/expired.

    Returns (ok, actions_reverted, message).
    """
    from zerowave.db import DB_PATH, get_snapshot, mark_snapshot_rolled_back

    snap = get_snapshot(snapshot_id)
    if not snap:
        return False, 0, f"snapshot {snapshot_id} not found"

    leases = get_active_leases()
    reverted = 0
    for lease in leases:
        if lease.get("snapshot_id") == snapshot_id:
            # Expire the lease immediately by setting expires_at to the past.
            import sqlite3

            conn = sqlite3.connect(DB_PATH, timeout=30.0)
            try:
                conn.execute(
                    "UPDATE active_leases SET expired = 1 WHERE lease_id = ?",
                    (lease["lease_id"],),
                )
                conn.commit()
                reverted += 1
            finally:
                conn.close()

    mark_snapshot_rolled_back(snapshot_id)
    return True, reverted, f"rolled back {reverted} action(s) from snapshot {snapshot_id}"


def refresh_ttl() -> int:
    """Expire all leases past their TTL.  Returns number expired."""
    return expire_ttl_leases()
