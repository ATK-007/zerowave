"""ZeroWave wave simulator — CLI.

Runs three phases against the ZeroWave FastAPI app (via TestClient by default,
or a live URL with --url):

  1. Normal salary-day traffic       -> must stay GREEN/YELLOW, 0 frozen accounts
  2. Pre-wave tremors                -> ₹1 bursts, off-hours admin edit, API probing
  3. Full attack wave                -> ORANGE/RED, staged approval, circuit breaker,
                                        approval execution, rollback

Usage:
    python scripts/simulate_wave.py          # TestClient (no server needed)
    python scripts/simulate_wave.py --url http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

# Force a clean, isolated test database + low circuit-breaker caps before any
# zerowave module is imported (settings are lru_cached at import time).
os.environ.setdefault("SHADOW_MODE", "false")
os.environ.setdefault("ZERO_DB_PATH", "/tmp/zerowave_sim.db")
os.environ.setdefault("MAX_FREEZE_ACCOUNTS", "3")
os.environ.setdefault("MAX_BLOCK_PCT", "50.0")
os.environ.setdefault("TTL_SECONDS", "3600")
if os.path.exists(os.environ["ZERO_DB_PATH"]):
    os.remove(os.environ["ZERO_DB_PATH"])

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from fastapi.testclient import TestClient
except Exception as exc:  # pragma: no cover - environment issue
    raise SystemExit(f"fastapi.testclient unavailable: {exc}")

from zerowave.app import app  # noqa: E402
from zerowave.config import get_settings, reset_settings  # noqa: E402
from zerowave.db import init_schema  # noqa: E402
from zerowave.models import TelemetryEvent  # noqa: E402

# Re-read env now that overrides are in place.
reset_settings()
SETTINGS = get_settings()

client = TestClient(app)

FAILURES = 0


def check(condition: bool, message: str) -> None:
    global FAILURES
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {message}")
    if not condition:
        FAILURES += 1


def post_telemetry(events):
    resp = client.post(
        "/api/v1/telemetry", json={"events": [e.model_dump(mode="json") for e in events]}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def salary_event(event_id: str, source_ip: str = "203.0.113.10") -> dict:
    return {
        "event_id": event_id,
        "timestamp": now_iso(),
        "source_ip": source_ip,
        "user_id": "emp-4421",
        "account_id": "acct-salary-001",
        "endpoint": "/payroll/v1/salary-credit",
        "status_code": 200,
        "amount": 45000.00,
        "currency": "INR",
        "is_off_hours": False,
        "is_admin_action": False,
        "role_changed": False,
        "asn": "AS12345-BANK",
        "vendor_id": None,
        "bot_signature": None,
        "failed_auth_count": 0,
        "approval_trail_present": True,
        "reconciliation_match": True,
        "session_id": "sess-salary-001",
    }


def tremor_event(event_id: str, kind: str, source_ip: str = "198.51.100.99") -> dict:
    base = {
        "event_id": event_id,
        "timestamp": now_iso(),
        "source_ip": source_ip,
        "user_id": "emp-9999",
        "account_id": "acct-mule-001",
        "endpoint": "/api/v1/transfer",
        "status_code": 200,
        "amount": 1.00,
        "currency": "INR",
        "is_off_hours": True,
        "is_admin_action": kind == "admin_edit",
        "role_changed": kind == "admin_edit",
        "asn": None,
        "vendor_id": "vendor-corp",
        "bot_signature": "botnet-alpha" if kind == "probe" else None,
        "failed_auth_count": 5 if kind == "probe" else 0,
        "approval_trail_present": False,
        "reconciliation_match": False,
        "session_id": f"sess-{kind}-{uuid.uuid4().hex[:6]}",
    }
    if kind == "probe":
        base["endpoint"] = "/corporate/portal/login"
        base["status_code"] = 401
        base["amount"] = None
    return base


def run_phase_1_normal() -> None:
    print("\n=== Phase 1: Normal salary-day traffic ===")
    events = [salary_event(f"norm-{i}") for i in range(12)]
    result = post_telemetry([TelemetryEvent(**e) for e in events])
    tiers = [a["tier"] for a in result["alarms"]]
    print(f"  tiers: {tiers}")
    check(all(t in ("GREEN", "YELLOW") for t in tiers), "all salary events stay GREEN/YELLOW")
    check(any(t == "GREEN" for t in tiers), "at least one GREEN event")

    status = client.get("/api/v1/status").json()
    print(f"  status: active_freezes={status['active_freezes']} pending={status['pending_approvals']}")
    check(status["active_freezes"] == 0, "zero accounts frozen during normal traffic")


def run_phase_2_tremors() -> None:
    print("\n=== Phase 2: Pre-wave tremors ===")
    from zerowave.models import TelemetryEvent

    events = [
        tremor_event("tremor-1", "rupee_burst"),
        tremor_event("tremor-2", "rupee_burst"),
        tremor_event("tremor-3", "rupee_burst"),
        tremor_event("tremor-4", "admin_edit"),
        tremor_event("tremor-5", "probe"),
    ]
    result = post_telemetry([TelemetryEvent(**e) for e in events])
    tiers = [a["tier"] for a in result["alarms"]]
    print(f"  tiers: {tiers}")
    check(any(t in ("YELLOW", "ORANGE", "RED") for t in tiers), "tremors elevate at least to YELLOW")

    # Off-hours admin + missing approval should be at least YELLOW.
    admin = result["alarms"][3]
    check(admin["tier"] in ("YELLOW", "ORANGE", "RED"), "off-hours admin edit escalates")
    probe = result["alarms"][4]
    check(probe["tier"] in ("YELLOW", "ORANGE", "RED"), "API probing escalates")


def run_phase_3_attack() -> None:
    print("\n=== Phase 3: Full attack wave ===")
    from zerowave.models import TelemetryEvent

    source_ip = "10.0.0.99"
    account_id = "acct-victim-001"

    # Build a big correlated wave: probes + ₹1 bursts + off-hours admin + missing approval.
    events = []
    for i in range(8):
        events.append(tremor_event(f"wave-probe-{i}", "probe", source_ip=source_ip))
    for i in range(6):
        events.append(tremor_event(f"wave-rupee-{i}", "rupee_burst", source_ip=source_ip))
    events.append(tremor_event("wave-admin", "admin_edit", source_ip=source_ip))
    events[-1]["account_id"] = account_id
    events[-1]["user_id"] = "attacker-admin"

    result = post_telemetry([TelemetryEvent(**e) for e in events])
    tiers = [a["tier"] for a in result["alarms"]]
    print(f"  tiers: {tiers}")
    reds = [t for t in tiers if t == "RED"]
    oranges = [t for t in tiers if t == "ORANGE"]
    print(f"  RED={len(reds)} ORANGE={len(oranges)}")
    check(len(reds) > 0 or len(oranges) > 0, "attack wave reaches ORANGE/RED")
    check(any(t in ("ORANGE", "RED") for t in tiers), "at least one escalated tier")

    # Staged approvals should exist for high-risk actions.
    approvals = client.get("/api/v1/approvals").json()
    pending = [a for a in approvals if a["status"] == "PENDING_APPROVAL"]
    print(f"  pending approvals: {len(pending)}")
    check(len(pending) > 0, "high-risk actions staged as PENDING_APPROVAL")

    # ---- Circuit breaker trip: freeze more accounts than MAX_FREEZE_ACCOUNTS ----
    print("\n  -- circuit breaker stress (freeze > MAX_FREEZE_ACCOUNTS) --")
    breaker_tripped = False
    for i in range(6):
        ev = TelemetryEvent(
            event_id=f"cb-{i}",
            timestamp=now_iso(),
            source_ip=source_ip,
            user_id=f"victim-{i}",
            account_id=f"acct-victim-cb-{i}",
            endpoint="/api/v1/transfer",
            status_code=200,
            amount=100000.0,
            currency="INR",
            is_off_hours=True,
            is_admin_action=False,
            role_changed=False,
            asn=None,
            vendor_id=None,
            bot_signature="botnet-alpha",
            failed_auth_count=0,
            approval_trail_present=False,
            reconciliation_match=False,
            session_id=f"sess-cb-{i}",
        )
        r = post_telemetry([ev])
        tier = r["alarms"][0]["tier"]
        if tier == "RED":
            breaker_tripped = True
    status = client.get("/api/v1/status").json()
    print(f"  after stress: active_freezes={status['active_freezes']} (cap={SETTINGS.MAX_FREEZE_ACCOUNTS})")
    check(status["active_freezes"] <= SETTINGS.MAX_FREEZE_ACCOUNTS, "circuit breaker caps freezes at MAX_FREEZE_ACCOUNTS")

    # ---- Approve one staged freeze -> executed ----
    print("\n  -- approve a staged freeze --")
    approvals = client.get("/api/v1/approvals").json()
    pending = [a for a in approvals if a["status"] == "PENDING_APPROVAL"]
    check(len(pending) > 0, "there is a pending approval to act on")
    target = pending[0]
    resp = client.post(
        f"/api/v1/approvals/{target['approval_id']}/decision",
        json={"decision": "approve", "decided_by": "soc-operator"},
    )
    check(resp.status_code == 200, "approval decision accepted")
    body = resp.json()
    print(f"  decision result: executed={body.get('executed')} decision={body.get('decision')}")

    # ---- Rollback the executed action via its snapshot ----
    action = body.get("action") or {}
    snap = action.get("snapshot_id")
    if snap:
        resp = client.post(f"/api/v1/rollback/{snap}")
        check(resp.status_code == 200, f"rollback accepted for snapshot {snap}")
        print(f"  rollback: {resp.json()}")
    else:
        print("  [skip rollback: no snapshot_id on executed action]")

    # TTL expiry maintenance.
    resp = client.post("/api/v1/maintenance/expire-ttl")
    check(resp.status_code == 200, "expire-ttl endpoint works")
    print(f"  expire-ttl: {resp.json()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroWave wave simulator")
    parser.add_argument("--url", help="Live base URL (e.g. http://127.0.0.1:8000); defaults to TestClient")
    args = parser.parse_args()

    global client
    if args.url:
        import httpx  # noqa: WPS433

        client = httpx.Client(base_url=args.url, timeout=20.0)

    # Ensure schema exists regardless of whether TestClient runs the lifespan.
    init_schema()

    try:
        run_phase_1_normal()
        run_phase_2_tremors()
        run_phase_3_attack()
    finally:
        if args.url:
            client.close()

    print("\n=== Summary ===")
    print(f"Failures: {FAILURES}")
    if FAILURES:
        print("SIMULATION: SOME CHECKS FAILED")
        return 1
    print("SIMULATION: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
