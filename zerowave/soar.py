"""SOAR playbooks — pre-ready containment actions with guardrail enforcement.

Low-risk  (rate_limit_ip, increase_logging): auto-execute when not in shadow
mode and within the circuit breaker.
High-risk (freeze_account, revoke_admin_role): always staged as
PENDING_APPROVAL pending a human decision via the API.
"""

from __future__ import annotations

from typing import Optional

from zerowave.config import get_settings
from zerowave.db import insert_approval, insert_telemetry
from zerowave.guardrails import (
    evaluate_high_risk_action,
    evaluate_low_risk_action,
    execute_approved_action,
    snapshot_entity,
)
from zerowave.models import AlarmTier, Decision, SOARAction, SOARStatus, TelemetryEvent


def build_playbook_actions(
    *,
    event: TelemetryEvent,
    tier: AlarmTier,
    risk,
    db_insert_event: bool = True,
) -> list[SOARAction]:
    """Decide which SOAR actions to run for an alarm, then enforce guardrails.

    Returns the list of SOARAction objects (each carries status/snapshot_id).
    Callers are responsible for persisting approvals/leases via db layer.
    """
    settings = get_settings()
    shadow = settings.SHADOW_MODE
    actions: list[SOARAction] = []

    if tier == AlarmTier.GREEN:
        # No containment needed; just observe.
        if db_insert_event:
            insert_telemetry(event, tier=tier.value, confidence=risk.confidence_score)
        return actions

    if tier == AlarmTier.YELLOW:
        # Low-risk: increase logging only (auto, non-disruptive).
        action = SOARAction(
            action_type="increase_logging",
            target=event.source_ip,
            tier=tier,
            reason="Yellow tier: increased logging for source IP",
        )
        result = evaluate_low_risk_action(
            action, pre_state={"event": event.model_dump(), "tier": tier.value}
        )
        action.status = SOARStatus.EXECUTED if result.enforced else SOARStatus.PENDING_APPROVAL
        action.snapshot_id = result.snapshot_id
        actions.append(action)
        if db_insert_event:
            insert_telemetry(event, tier=tier.value, confidence=risk.confidence_score)
        return actions

    # ORANGE / RED: correlated, escalated.
    # Low-risk rate limit on the source IP (auto if allowed).
    rate_action = SOARAction(
        action_type="rate_limit_ip",
        target=event.source_ip,
        tier=tier,
        reason=f"{tier.value} tier: rate-limit source IP",
    )
    r_result = evaluate_low_risk_action(
        rate_action,
        pre_state={"event": event.model_dump(), "tier": tier.value},
    )
    rate_action.status = SOARStatus.EXECUTED if r_result.enforced else SOARStatus.PENDING_APPROVAL
    rate_action.snapshot_id = r_result.snapshot_id
    rate_action.lease_id = r_result.lease_id
    actions.append(rate_action)

    # High-risk actions are staged for human approval (never auto-executed).
    if event.account_id and not get_settings().is_allowlisted(event.account_id):
        freeze_action = SOARAction(
            action_type="freeze_account",
            target=event.account_id,
            tier=tier,
            reason=f"{tier.value} tier: freeze account pending approval",
        )
        f_result = evaluate_high_risk_action(
            freeze_action,
            pre_state={"event": event.model_dump(), "tier": tier.value},
        )
        freeze_action.status = SOARStatus.PENDING_APPROVAL
        freeze_action.snapshot_id = f_result.snapshot_id
        actions.append(freeze_action)
        _stage_approval(freeze_action, freeze_action.snapshot_id)

    if event.is_admin_action or event.role_changed:
        revoke_action = SOARAction(
            action_type="revoke_admin_role",
            target=event.user_id or event.source_ip,
            tier=tier,
            reason=f"{tier.value} tier: revoke admin role pending approval",
        )
        r2_result = evaluate_high_risk_action(
            revoke_action,
            pre_state={"event": event.model_dump(), "tier": tier.value},
        )
        revoke_action.status = SOARStatus.PENDING_APPROVAL
        revoke_action.snapshot_id = r2_result.snapshot_id
        actions.append(revoke_action)
        _stage_approval(revoke_action, revoke_action.snapshot_id)

    if db_insert_event:
        insert_telemetry(event, tier=tier.value, confidence=risk.confidence_score)

    return actions


def _stage_approval(action: SOARAction, snapshot_id: Optional[str] = None) -> None:
    """Persist a PENDING_APPROVAL record for a high-risk SOAR action."""
    import uuid
    from datetime import datetime, timezone

    approval_id = f"appr-{uuid.uuid4().hex[:12]}"
    action.action_id = f"act-{uuid.uuid4().hex[:8]}"
    insert_approval(
        {
            "approval_id": approval_id,
            "action_id": action.action_id,
            "action_type": action.action_type.value,
            "target": action.target,
            "status": SOARStatus.PENDING_APPROVAL.value,
            "decision": None,
            "decided_by": None,
            "decided_at": None,
            "snapshot_id": snapshot_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
    )


def decide_and_execute(approval_id: str, decision: Decision, decided_by: str) -> Optional[SOARAction]:
    """Apply an operator decision to a staged approval and execute if approved."""
    from zerowave.db import decide_approval, get_approvals

    # Record the operator decision (idempotent: only acts while PENDING_APPROVAL).
    decide_approval(approval_id, decision, decided_by)

    # Find the staged action associated with this approval.
    for appr in get_approvals():
        if appr["approval_id"] == approval_id:
            action = SOARAction(
                action_id=appr["action_id"],
                action_type=appr["action_type"],
                target=appr["target"],
                status=SOARStatus.PENDING_APPROVAL,
                tier=AlarmTier.RED,
                reason="operator decision",
                snapshot_id=appr.get("snapshot_id"),
            )
            if decision == Decision.APPROVE:
                result = execute_approved_action(action)
                action.status = SOARStatus.EXECUTED if result.enforced else SOARStatus.PENDING_APPROVAL
                action.snapshot_id = result.snapshot_id
                action.lease_id = result.lease_id
            else:
                action.status = SOARStatus.REJECTED
            return action
    return None
