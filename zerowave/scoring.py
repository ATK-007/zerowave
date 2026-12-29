"""Multi-signal anomaly engine targeting the five banking edge blind spots.

Blind spots:
  1. Edge / API probing & 401/403 spikes
  2. Missing approval trail / reconciliation mismatch
  3. ₹1 test / verification bursts & mule velocity
  4. Vendor / ASN / bot-signature clustering
  5. Off-hours admin / privilege drift

The engine is fully deterministic (no external calls) so behaviour is
reproducible in tests and production alike.  ``confidence_score`` is 0.0-1.0.
Escalation to ORANGE/RED requires *correlated* signals — two or more active
anomalies — so a single noisy signal can never trigger a high tier by itself.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from zerowave.db import count_events_last_window, get_recent_telemetry
from zerowave.models import (
    AlarmTier,
    RiskScore,
    SignalDetail,
    TelemetryEvent,
)
from zerowave.velocity import get_velocity

# A signal is "active" (counts toward correlation) when its strength meets this.
_ACTIVE_THRESHOLD = 0.40

# Tier thresholds
_GREEN_MAX = 0.30
_YELLOW_MAX = 0.60
_ORANGE_MIN_CONF = 0.60
_RED_MIN_CONF = 0.85

_ORANGE_MIN_CORRELATED = 2
_RED_MIN_CORRELATED = 3

# Weights must sum to 1.0
_W_PROBE = 0.20
_W_APPROVAL = 0.20
_W_MULE = 0.25
_W_CLUSTER = 0.20
_W_PRIVILEGE = 0.15


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, value))


def _sigmoid_rate(count: int, half_life: int) -> float:
    """Map a raw count into a 0-1 strength using a saturating curve."""
    if count <= 0:
        return 0.0
    return count / (count + half_life)


def _is_small_test_amount(amount) -> bool:
    """₹1 test/verification burst detection (tolerates tiny float noise)."""
    if amount is None:
        return False
    try:
        return abs(float(amount) - 1.0) < 0.01
    except (TypeError, ValueError):
        return False


def compute_risk(
    event: TelemetryEvent,
    recent: List[dict] | None = None,
    velocity=None,
    tenant_id: str = "default",
) -> RiskScore:
    """Compute the multi-signal risk score for a single telemetry event.

    ``recent`` is a list of previously-stored telemetry dicts for the same
    source_ip (or account) used to derive velocity / clustering context.
    ``velocity`` is an optional VelocityTracker for real-time counters.
    """
    if recent is None:
        recent = []

    vel = velocity or get_velocity(tenant_id)

    # Record this event for future velocity lookups.
    vel.record("source_ip", event.source_ip)
    if event.asn:
        vel.record("asn", event.asn)
    if event.vendor_id:
        vel.record("vendor_id", event.vendor_id)
    if event.session_id:
        vel.record("session_id", event.session_id)

    # ---------- Signal 1: Edge / API probing & 401-403 spikes ------------- #
    failed_auth = event.failed_auth_count or 0
    is_auth_failure = event.status_code in (401, 403)
    probe_count = sum(
        1 for r in recent if r.get("status_code") in (401, 403)
    )
    # Augment with real-time velocity of all events from this source IP.
    ip_velocity = vel.count("source_ip", event.source_ip, 3600)
    probe_strength = _clamp(
        0.5 * _sigmoid_rate(failed_auth, 3)
        + 0.3 * (1.0 if is_auth_failure else 0.0)
        + 0.2 * _sigmoid_rate(max(probe_count, ip_velocity // 10), 5)
    )
    probe_active = probe_strength >= _ACTIVE_THRESHOLD

    # ---------- Signal 2: Missing approval trail / reconciliation mismatch - #
    approval_missing = not event.approval_trail_present
    recon_mismatch = not event.reconciliation_match
    approval_strength = _clamp(
        0.6 * (1.0 if approval_missing else 0.0)
        + 0.4 * (1.0 if recon_mismatch else 0.0)
    )
    approval_active = approval_strength >= _ACTIVE_THRESHOLD

    # ---------- Signal 3: ₹1 test bursts & mule velocity ------------------- #
    small_test = _is_small_test_amount(event.amount)
    small_tx_recent = sum(
        1 for r in recent if _is_small_test_amount(r.get("amount"))
    )
    # Augment with real-time velocity of ₹1 events from this source IP.
    if small_test:
        vel.record("source_ip:amount:1", event.source_ip)
    mule_velocity = vel.count("source_ip:amount:1", event.source_ip, 3600)
    mule_strength = _clamp(
        0.5 * (1.0 if small_test else 0.0)
        + 0.5 * _sigmoid_rate(max(small_tx_recent, mule_velocity), 4)
    )
    mule_active = mule_strength >= _ACTIVE_THRESHOLD

    # ---------- Signal 4: Vendor / ASN / bot-signature clustering ---------- #
    unknown_asn = event.asn is None or str(event.asn).strip().lower() in {
        "",
        "unknown",
        "none",
        "null",
    }
    bot_present = bool(event.bot_signature)
    vendor_recent = sum(1 for r in recent if r.get("vendor_id") == event.vendor_id)
    # Augment with real-time velocity from this vendor_id.
    vendor_velocity = vel.count("vendor_id", event.vendor_id, 3600) if event.vendor_id else 0
    cluster_strength = _clamp(
        0.4 * (1.0 if unknown_asn else 0.0)
        + 0.4 * (1.0 if bot_present else 0.0)
        + 0.2 * _sigmoid_rate(max(vendor_recent, vendor_velocity // 10), 3)
    )
    cluster_active = cluster_strength >= _ACTIVE_THRESHOLD

    # ---------- Signal 5: Off-hours admin / privilege drift ---------------- #
    admin_off_hours = bool(event.is_admin_action and event.is_off_hours)
    role_drift = bool(event.role_changed)
    privilege_strength = _clamp(
        0.6 * (1.0 if admin_off_hours else 0.0)
        + 0.4 * (1.0 if role_drift else 0.0)
    )
    privilege_active = privilege_strength >= _ACTIVE_THRESHOLD

    signals = [
        SignalDetail(
            name="edge_api_probing",
            strength=round(probe_strength, 4),
            active=probe_active,
            reason=(
                "failed_auth=%d status=%s recent_4xx=%d"
                % (failed_auth, event.status_code, probe_count)
            ),
        ),
        SignalDetail(
            name="approval_reconciliation_bypass",
            strength=round(approval_strength, 4),
            active=approval_active,
            reason=(
                "approval_trail=%s reconciliation=%s"
                % (event.approval_trail_present, event.reconciliation_match)
            ),
        ),
        SignalDetail(
            name="one_rupee_mule_burst",
            strength=round(mule_strength, 4),
            active=mule_active,
            reason=(
                "amount=%s small_test=%s recent_small=%d"
                % (event.amount, small_test, small_tx_recent)
            ),
        ),
        SignalDetail(
            name="vendor_asn_bot_cluster",
            strength=round(cluster_strength, 4),
            active=cluster_active,
            reason=(
                "asn=%s bot=%s vendor_recent=%d"
                % (event.asn, bool(event.bot_signature), vendor_recent)
            ),
        ),
        SignalDetail(
            name="off_hours_privilege_drift",
            strength=round(privilege_strength, 4),
            active=privilege_active,
            reason=(
                "off_hours=%s admin=%s role_changed=%s"
                % (event.is_off_hours, event.is_admin_action, event.role_changed)
            ),
        ),
    ]

    active_signals = [s for s in signals if s.active]
    correlated_count = len(active_signals)

    # Weighted confidence from *all* signal strengths (active or not).
    confidence = _clamp(
        _W_PROBE * probe_strength
        + _W_APPROVAL * approval_strength
        + _W_MULE * mule_strength
        + _W_CLUSTER * cluster_strength
        + _W_PRIVILEGE * privilege_strength
    )

    reasons: List[str] = []
    for s in active_signals:
        reasons.append(f"{s.name} (strength {s.strength:.2f}): {s.reason}")

    # ---- Tier derivation with correlated-signal gating ------------------- #
    tier = AlarmTier.GREEN
    escalatable = False

    if confidence >= _RED_MIN_CONF and correlated_count >= _RED_MIN_CORRELATED:
        tier = AlarmTier.RED
        escalatable = True
    elif confidence >= _ORANGE_MIN_CONF and correlated_count >= _ORANGE_MIN_CORRELATED:
        tier = AlarmTier.ORANGE
        escalatable = True
    elif correlated_count >= 1:
        # Any single active anomaly lifts to YELLOW, but never to ORANGE/RED
        # without correlation (enforced above).
        tier = AlarmTier.YELLOW
    elif confidence >= _GREEN_MAX:
        tier = AlarmTier.YELLOW
    else:
        tier = AlarmTier.GREEN

    return RiskScore(
        event_id=event.event_id,
        confidence_score=round(confidence, 4),
        tier=tier,
        signals=signals,
        correlated_signal_count=correlated_count,
        reasons=reasons,
        escalatable=escalatable,
    )


def tier_for_confidence(confidence: float, correlated: int) -> AlarmTier:
    """Pure helper: derive tier from confidence and correlated-signal count."""
    if confidence >= _RED_MIN_CONF and correlated >= _RED_MIN_CORRELATED:
        return AlarmTier.RED
    if confidence >= _ORANGE_MIN_CONF and correlated >= _ORANGE_MIN_CORRELATED:
        return AlarmTier.ORANGE
    if confidence >= _GREEN_MAX:
        return AlarmTier.YELLOW
    return AlarmTier.GREEN
