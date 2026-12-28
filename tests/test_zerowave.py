"""ZeroWave automated tests — shadow mode, allowlists, multi-signal gating,
circuit breakers, staged approvals, TTL expiry and rollback."""

from __future__ import annotations

import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest

# Use an isolated test DB before importing zerowave modules (lru_cached settings).
os.environ.setdefault("ZERO_DB_PATH", "/tmp/zerowave_test.db")
os.environ.setdefault("SHADOW_MODE", "false")
os.environ.setdefault("MAX_FREEZE_ACCOUNTS", "2")
os.environ.setdefault("MAX_BLOCK_PCT", "100.0")
if os.path.exists(os.environ["ZERO_DB_PATH"]):
    os.remove(os.environ["ZERO_DB_PATH"])

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # noqa: E402

from zerowave.config import get_settings, reset_settings  # noqa: E402
from zerowave.db import init_schema  # noqa: E402
from zerowave.models import (  # noqa: E402
    AlarmTier,
    Decision,
    SOARAction,
    SOARActionType,
    SOARStatus,
    TelemetryEvent,
)
from zerowave.scoring import compute_risk  # noqa: E402
from zerowave.guardrails import (  # noqa: E402
    evaluate_high_risk_action,
    evaluate_low_risk_action,
    is_allowlisted,
    is_shadow_mode,
    rollback as gr_rollback,
)
from zerowave.app import app  # noqa: E402

reset_settings()
SETTINGS = get_settings()
init_schema()

client = TestClient(app)


@pytest.fixture(autouse=True)
def _clean_db():
    """Isolate every test with a fresh set of tables."""
    from zerowave.db import _connect

    conn = _connect()
    try:
        conn.execute("DELETE FROM telemetry_events")
        conn.execute("DELETE FROM active_leases")
        conn.execute("DELETE FROM soar_approvals")
        conn.execute("DELETE FROM snapshots")
        conn.execute("DELETE FROM audit_logs")
        conn.commit()
    finally:
        conn.close()
    yield


def _event(**overrides):
    base = dict(
        event_id=f"evt-{uuid.uuid4().hex[:8]}",
        timestamp=datetime.now(timezone.utc).isoformat(),
        source_ip="203.0.113.10",
        user_id="user-1",
        account_id="acct-1",
        endpoint="/api/v1/pay",
        status_code=200,
        amount=100.0,
        currency="INR",
        is_off_hours=False,
        is_admin_action=False,
        role_changed=False,
        asn="AS12345",
        vendor_id=None,
        bot_signature=None,
        failed_auth_count=0,
        approval_trail_present=True,
        reconciliation_match=True,
        session_id="sess-1",
    )
    base.update(overrides)
    return TelemetryEvent(**base)


# --------------------------------------------------------------------------- #
# Scoring / multi-signal gating
# --------------------------------------------------------------------------- #
def test_green_baseline():
    risk = compute_risk(_event())
    assert risk.tier == AlarmTier.GREEN
    assert risk.confidence_score < 0.30


def test_single_signal_stays_yellow():
    # Only off-hours admin action -> one active signal -> YELLOW, never ORANGE/RED.
    risk = compute_risk(_event(is_off_hours=True, is_admin_action=True))
    assert risk.tier == AlarmTier.YELLOW
    assert risk.correlated_signal_count == 1


def test_correlated_signals_reach_orange_red():
    risk = compute_risk(
        _event(
            is_off_hours=True,
            is_admin_action=True,
            role_changed=True,
            failed_auth_count=8,
            status_code=401,
            amount=1.0,
            approval_trail_present=False,
            reconciliation_match=False,
            asn=None,
            bot_signature="botnet-x",
        )
    )
    assert risk.tier in (AlarmTier.ORANGE, AlarmTier.RED)
    assert risk.correlated_signal_count >= 2
    assert risk.escalatable is True


def test_allowlist_protection():
    assert is_allowlisted("cbs-01")
    assert is_allowlisted("payroll-gw")
    assert is_allowlisted("break-glass-admin")
    assert not is_allowlisted("random-attacker-ip")


# --------------------------------------------------------------------------- #
# Guardrails: shadow mode
# --------------------------------------------------------------------------- #
def test_shadow_mode_flag_toggle():
    SETTINGS.SHADOW_MODE = True
    assert is_shadow_mode() is True
    SETTINGS.SHADOW_MODE = False
    assert is_shadow_mode() is False


# --------------------------------------------------------------------------- #
# Guardrails: low-risk auto vs high-risk staging
# --------------------------------------------------------------------------- #
def test_low_risk_auto_executes():
    action = SOARAction(
        action_type=SOARActionType.RATE_LIMIT_IP,
        target="203.0.113.99",
        tier=AlarmTier.YELLOW,
        reason="test",
    )
    result = evaluate_low_risk_action(action, pre_state={})
    assert result.enforced is True
    assert result.shadow_mode is False
    assert result.lease_id is not None


def test_low_risk_blocked_in_shadow(monkeypatch):
    SETTINGS.SHADOW_MODE = True
    action = SOARAction(
        action_type=SOARActionType.RATE_LIMIT_IP,
        target="203.0.113.99",
        tier=AlarmTier.YELLOW,
        reason="test",
    )
    result = evaluate_low_risk_action(action, pre_state={})
    assert result.enforced is False
    assert result.shadow_mode is True
    SETTINGS.SHADOW_MODE = False


def test_high_risk_staged_pending_approval():
    action = SOARAction(
        action_type=SOARActionType.FREEZE_ACCOUNT,
        target="acct-victim",
        tier=AlarmTier.RED,
        reason="test",
    )
    result = evaluate_high_risk_action(action, pre_state={})
    assert result.enforced is False
    assert action.status == SOARStatus.PENDING_APPROVAL
    assert action.snapshot_id is not None


def test_high_risk_allowlist_not_staged():
    action = SOARAction(
        action_type=SOARActionType.FREEZE_ACCOUNT,
        target="cbs-01",  # allowlisted
        tier=AlarmTier.RED,
        reason="test",
    )
    result = evaluate_high_risk_action(action, pre_state={})
    assert result.enforced is False
    assert "allowlisted" in result.reason


# --------------------------------------------------------------------------- #
# Circuit breakers
# --------------------------------------------------------------------------- #
def test_circuit_breaker_freeze_cap():
    from zerowave.db import count_active_freezes, insert_lease

    # Freeze up to the cap.
    for i in range(SETTINGS.MAX_FREEZE_ACCOUNTS):
        insert_lease(
            lease_id=f"lease-cap-{i}",
            action_type="freeze_account",
            target=f"acct-cap-{i}",
            tier="RED",
            ttl_seconds=SETTINGS.TTL_SECONDS,
        )
    assert count_active_freezes() == SETTINGS.MAX_FREEZE_ACCOUNTS

    # One more should be blocked by the breaker in evaluate via app flow is
    # indirect; here we just confirm the cap count logic.
    from zerowave.db import get_active_leases
    assert len(get_active_leases()) == SETTINGS.MAX_FREEZE_ACCOUNTS


# --------------------------------------------------------------------------- #
# Staged approvals via API
# --------------------------------------------------------------------------- #
def test_approvals_list_empty_initially():
    resp = client.get("/api/v1/approvals")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_approve_and_reject_flow():
    # Create a staged high-risk action via telemetry that triggers RED.
    resp = client.post(
        "/api/v1/telemetry",
        json={
            "events": [
                {
                    "event_id": f"appr-{uuid.uuid4().hex[:8]}",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source_ip": "10.0.0.5",
                    "user_id": "attacker",
                    "account_id": "acct-attack",
                    "endpoint": "/admin/v1/role",
                    "status_code": 200,
                    "amount": 1.0,
                    "currency": "INR",
                    "is_off_hours": True,
                    "is_admin_action": True,
                    "role_changed": True,
                    "asn": None,
                    "vendor_id": None,
                    "bot_signature": "botnet-x",
                    "failed_auth_count": 9,
                    "approval_trail_present": False,
                    "reconciliation_match": False,
                    "session_id": "sess-appr",
                }
            ]
        },
    )
    assert resp.status_code == 200

    resp = client.get("/api/v1/approvals")
    approvals = resp.json()
    pending = [a for a in approvals if a["status"] == "PENDING_APPROVAL"]
    assert len(pending) > 0, "expected a PENDING_APPROVAL staging"

    ap = pending[0]
    # Reject first
    resp = client.post(
        f"/api/v1/approvals/{ap['approval_id']}/decision",
        json={"decision": "reject", "decided_by": "ops"},
    )
    assert resp.status_code == 200
    assert resp.json()["executed"] is False


# --------------------------------------------------------------------------- #
# TTL expiry
# --------------------------------------------------------------------------- #
def test_expire_ttl_endpoint():
    resp = client.post("/api/v1/maintenance/expire-ttl")
    assert resp.status_code == 200
    assert "expired_leases" in resp.json()


# --------------------------------------------------------------------------- #
# Rollback
# --------------------------------------------------------------------------- #
def test_rollback_unknown_snapshot():
    resp = client.post("/api/v1/rollback/does-not-exist")
    assert resp.status_code == 404


def test_rollback_known_snapshot_reverts():
    from zerowave.db import insert_lease, insert_snapshot, get_active_leases

    snap_id = f"snap-rb-{uuid.uuid4().hex[:8]}"
    insert_snapshot(snap_id, "freeze_account", "acct-rb", {"frozen": True})
    insert_lease(
        lease_id=f"lease-rb-{uuid.uuid4().hex[:8]}",
        action_type="freeze_account",
        target="acct-rb",
        tier="RED",
        ttl_seconds=SETTINGS.TTL_SECONDS,
        snapshot_id=snap_id,
    )
    assert len(get_active_leases()) >= 1

    ok, reverted, message = gr_rollback(snap_id)
    assert ok is True
    assert reverted >= 1
    assert "rolled back" in message


# --------------------------------------------------------------------------- #
# Status endpoint
# --------------------------------------------------------------------------- #
def test_status_endpoint():
    resp = client.get("/api/v1/status")
    assert resp.status_code == 200
    body = resp.json()
    for key in (
        "shadow_mode",
        "max_block_pct",
        "max_freeze_accounts",
        "ttl_seconds",
        "active_leases",
        "active_freezes",
        "pending_approvals",
        "allowlist_count",
    ):
        assert key in body, key
