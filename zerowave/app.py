"""ZeroWave FastAPI application.

Endpoints:
  POST  /api/v1/telemetry          (analyst)
  GET   /api/v1/status             (viewer)
  GET   /api/v1/approvals          (viewer)
  POST  /api/v1/approvals/{id}/decision  (analyst)
  POST  /api/v1/rollback/{snapshot_id}   (analyst)
  POST  /api/v1/maintenance/expire-ttl   (admin)
  POST  /api/v1/config/shadow-mode       (admin)
  POST  /api/v1/auth/token               (api key auth)
  POST  /api/v1/auth/api-keys            (admin)
  GET   /api/v1/auth/api-keys            (admin)
  DELETE /api/v1/auth/api-keys/{key_id}  (admin)
  GET   /api/v1/audit/verify             (viewer)
  POST  /api/v1/ingest/nginx               (analyst)
  POST  /api/v1/ingest/generic-webhook     (analyst)
  WS   /ws/alarms                          (viewer)
  GET   /                                  SOC dashboard
  GET   /metrics                           Prometheus metrics
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles

from zerowave.auth import (
    create_access_token,
    generate_api_key,
    hash_api_key,
    is_auth_enabled,
)
from zerowave.config import get_settings, reset_settings
from zerowave.deps import get_current_user, require_admin, require_analyst, require_viewer
from zerowave.db import (
    decide_approval,
    expire_ttl_leases,
    get_active_leases,
    get_approvals,
    get_recent_telemetry,
    get_stats,
    init_schema,
    insert_audit,
    insert_telemetry,
)
from zerowave.guardrails import (
    confidence_gate_ok,
    evaluate_high_risk_action,
    evaluate_low_risk_action,
    execute_approved_action,
    is_allowlisted,
    is_shadow_mode,
    rollback as gr_rollback,
)
from zerowave.models import (
    AlarmTier,
    ApprovalDecisionRequest,
    ApprovalItem,
    Decision,
    RiskScore,
    SOARAction,
    SOARStatus,
    StatusResponse,
    TelemetryEvent,
    TelemetryRequest,
    TelemetryResponse,
)
from zerowave.scoring import compute_risk
from zerowave.soar import build_playbook_actions, decide_and_execute
from zerowave.explainer import explain
from zerowave.storage import get_storage
from zerowave.ws import manager
from zerowave import metrics


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_schema()
    manager.start_redis_listener()
    yield
    manager.stop_redis_listener()


app = FastAPI(
    title="ZeroWave",
    description="Predictive Banking Early-Warning Alarm & Guardrailed SOAR Containment Engine",
    version="1.0.0",
    lifespan=lifespan,
)

# Serve static dashboard assets.
app.mount("/static", StaticFiles(directory="zerowave/static"), name="static")


# --------------------------------------------------------------------------- #
# Dashboard & metrics
# --------------------------------------------------------------------------- #
@app.get("/")
async def dashboard() -> Response:
    """Serve the SOC console."""
    with open("zerowave/static/index.html", "r") as f:
        return Response(content=f.read(), media_type="text/html")


@app.get("/metrics")
async def prometheus_metrics() -> Response:
    """Prometheus text exposition format."""
    return Response(content=metrics.metrics_output(), media_type=metrics.metrics_content_type())


@app.middleware("http")
async def latency_middleware(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    duration = time.time() - start
    metrics.REQUEST_LATENCY_SECONDS.labels(method=request.method, endpoint=request.url.path).observe(duration)
    return response


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _approval_to_item(row: dict) -> ApprovalItem:
    return ApprovalItem(
        approval_id=row["approval_id"],
        action_id=row["action_id"],
        action_type=row["action_type"],
        target=row["target"],
        status=row["status"],
        decision=Decision(row["decision"]) if row.get("decision") else None,
        decided_by=row.get("decided_by"),
        decided_at=row.get("decided_at"),
        created_at=row["created_at"],
    )


def _audit(action: str, actor: Optional[str], target: Optional[str], details: dict, tenant_id: str):
    """Append a hash-chained audit entry (best-effort; never blocks the request)."""
    try:
        insert_audit(action=action, actor=actor, target=target, details=details, tenant_id=tenant_id)
    except Exception:  # pragma: no cover - audit must not break the request path
        pass


async def _process_events(
    events: List[TelemetryEvent],
    user: dict,
) -> TelemetryResponse:
    """Shared processing: score, guardrails, SOAR, explain, audit, broadcast."""
    settings = get_settings()
    storage = get_storage()
    tenant_id = user["tenant_id"]
    alarms: List = []

    for event in events:
        recent = get_recent_telemetry(
            source_ip=event.source_ip, window_seconds=3600, limit=200, tenant_id=tenant_id
        )
        risk: RiskScore = compute_risk(event, recent)

        # Guardrail 4 — correlated confidence gating (re-assert for ORANGE/RED).
        gate_ok, _gate_reason = confidence_gate_ok(risk.tier, risk.correlated_signal_count)
        if not gate_ok and risk.tier in (AlarmTier.ORANGE, AlarmTier.RED):
            risk.tier = AlarmTier.YELLOW
            risk.escalatable = False

        actions = build_playbook_actions(
            event=event, tier=risk.tier, risk=risk, db_insert_event=True
        )

        explanation = explain(event, risk)

        snapshot_id = None
        for a in actions:
            if a.snapshot_id:
                snapshot_id = a.snapshot_id
                break

        alarms.append(
            {
                "event_id": event.event_id,
                "tier": risk.tier,
                "confidence_score": risk.confidence_score,
                "correlated_signal_count": risk.correlated_signal_count,
                "escalatable": risk.escalatable,
                "signals": risk.signals,
                "reasons": risk.reasons,
                "soar_actions": actions,
                "explanation": explanation,
                "snapshot_id": snapshot_id,
                "shadow_mode": settings.SHADOW_MODE,
                "enforced": any(a.status == SOARStatus.EXECUTED for a in actions),
            }
        )

        _audit(
            "telemetry.ingest",
            actor=user.get("key_id") or "system",
            target=event.source_ip,
            details={
                "tier": risk.tier.value,
                "confidence": risk.confidence_score,
                "signals": [s.name for s in risk.signals if s.active],
            },
            tenant_id=tenant_id,
        )

        metrics.record_telemetry_event(risk.tier.value, tenant_id)

        for a in actions:
            metrics.record_soar_action(a.action_type.value, a.status.value)

        # Broadcast live alarm to WebSocket clients (SOC dashboard, etc.).
        alarm_out = dict(alarms[-1])
        alarm_out["signals"] = [s.model_dump() for s in alarm_out["signals"]]
        alarm_out["tier"] = (
            alarm_out["tier"].value if hasattr(alarm_out["tier"], "value") else str(alarm_out["tier"])
        )
        asyncio.create_task(
            manager.broadcast(
                {
                    "type": "alarm",
                    "tier": alarm_out["tier"],
                    "data": alarm_out,
                }
            )
        )

    return TelemetryResponse(processed=len(events), alarms=alarms)


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/v1/telemetry", response_model=TelemetryResponse)
async def ingest_telemetry(
    request: TelemetryRequest,
    user = Depends(require_analyst),
) -> TelemetryResponse:
    """Ingest telemetry, score it, run guardrails + SOAR playbooks."""
    return await _process_events(request.events, user)


# --------------------------------------------------------------------------- #
# Ingestors (nginx / generic webhook -> TelemetryEvent)
# --------------------------------------------------------------------------- #
@app.post("/api/v1/ingest/nginx")
async def ingest_nginx_endpoint(
    lines: list[str],
    user = Depends(require_analyst),
):
    """Parse nginx access log lines and process them as telemetry events."""
    from zerowave.integrations.ingestors import ingest_nginx

    events = ingest_nginx(lines)
    return await _process_events(events, user)


@app.post("/api/v1/ingest/generic-webhook")
async def ingest_generic_webhook_endpoint(
    payload: dict,
    user = Depends(require_analyst),
):
    """Normalize an arbitrary JSON webhook payload into a telemetry event."""
    from zerowave.integrations.ingestors import ingest_generic_webhook

    event = ingest_generic_webhook(payload)
    return await _process_events([event], user)


@app.get("/api/v1/status", response_model=StatusResponse)
async def status(user = Depends(require_viewer)) -> StatusResponse:
    settings = get_settings()
    storage = get_storage()
    tenant_id = user["tenant_id"]
    stats = storage.get_stats(tenant_id=tenant_id)
    return StatusResponse(
        shadow_mode=settings.SHADOW_MODE,
        max_block_pct=settings.MAX_BLOCK_PCT,
        max_freeze_accounts=settings.MAX_FREEZE_ACCOUNTS,
        ttl_seconds=settings.TTL_SECONDS,
        active_leases=stats["active_leases"],
        active_freezes=stats["active_freezes"],
        pending_approvals=stats["pending_approvals"],
        allowlist_count=len(settings.allowlist),
    )


@app.get("/api/v1/approvals", response_model=List[ApprovalItem])
async def list_approvals(user = Depends(require_viewer)) -> List[ApprovalItem]:
    storage = get_storage()
    tenant_id = user["tenant_id"]
    rows = storage.get_approvals(tenant_id=tenant_id)
    return [_approval_to_item(r) for r in rows]


@app.post("/api/v1/approvals/{approval_id}/decision")
async def decision_approval(
    approval_id: str = Path(..., description="Approval identifier"),
    req: ApprovalDecisionRequest = ...,
    user = Depends(require_analyst),
):
    """Approve or reject a staged high-risk SOAR action."""
    storage = get_storage()
    tenant_id = user["tenant_id"]
    action = decide_and_execute(approval_id, req.decision, req.decided_by)
    if action is None:
        raise HTTPException(status_code=404, detail="Approval not found or already decided")

    _audit(
        "soar.decision",
        actor=req.decided_by,
        target=approval_id,
        details={"decision": req.decision, "executed": action.status == SOARStatus.EXECUTED},
        tenant_id=tenant_id,
    )

    return {
        "approval_id": approval_id,
        "decision": req.decision,
        "decided_by": req.decided_by,
        "executed": action.status == SOARStatus.EXECUTED,
        "action": action,
    }


@app.post("/api/v1/rollback/{snapshot_id}")
async def rollback(
    snapshot_id: str = Path(..., description="Snapshot identifier"),
    user = Depends(require_analyst),
):
    """1-click rollback of actions tied to a snapshot."""
    storage = get_storage()
    tenant_id = user["tenant_id"]
    ok, reverted, message = gr_rollback(snapshot_id)

    _audit(
        "soar.rollback",
        actor=user.get("key_id") or "system",
        target=snapshot_id,
        details={"ok": ok, "reverted": reverted},
        tenant_id=tenant_id,
    )

    if not ok:
        raise HTTPException(status_code=404, detail=message)
    return {
        "snapshot_id": snapshot_id,
        "rolled_back": ok,
        "actions_reverted": reverted,
        "message": message,
    }


@app.post("/api/v1/maintenance/expire-ttl")
async def expire_ttl(user = Depends(require_admin)):
    """Expire all TTL leases past their TTL. Returns number expired."""
    storage = get_storage()
    n = storage.expire_ttl_leases()
    _audit(
        "maintenance.expire_ttl",
        actor=user.get("key_id") or "system",
        target=None,
        details={"expired": n},
        tenant_id=user["tenant_id"],
    )
    return {"expired_leases": n}


@app.post("/api/v1/config/shadow-mode")
async def set_shadow_mode(
    enable: bool = Path(..., description="Enable or disable shadow mode"),
    user = Depends(require_admin),
):
    """Toggle shadow mode at runtime (log-only vs enforcement)."""
    settings = get_settings()
    settings.SHADOW_MODE = bool(enable)
    reset_settings()
    _audit(
        "config.shadow_mode",
        actor=user.get("key_id") or "system",
        target=None,
        details={"shadow_mode": settings.SHADOW_MODE},
        tenant_id=user["tenant_id"],
    )
    return {"shadow_mode": settings.SHADOW_MODE, "message": "shadow mode updated"}


# --------------------------------------------------------------------------- #
# Auth endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/v1/auth/token")
async def auth_token(api_key: str):
    """Exchange an API key for a JWT access token."""
    if not is_auth_enabled():
        raise HTTPException(status_code=403, detail="Authentication is not enabled")
    storage = get_storage()
    key_record = storage.get_api_key_by_hash(hash_api_key(api_key))
    if not key_record:
        raise HTTPException(status_code=401, detail="Invalid API key")
    token = create_access_token(
        {
            "tenant_id": key_record["tenant_id"],
            "role": key_record["role"],
            "key_id": key_record["key_id"],
        }
    )
    storage.update_api_key_last_used(key_record["key_id"])
    return {"access_token": token, "token_type": "bearer"}


@app.post("/api/v1/auth/api-keys")
async def create_api_key(role: str = "viewer", user = Depends(require_admin)):
    """Issue a new API key. Returns the plaintext key once."""
    storage = get_storage()
    tenant_id = user["tenant_id"]
    key_id = f"key-{hashlib.sha256(generate_api_key().encode()).hexdigest()[:12]}"
    plaintext = generate_api_key()
    storage.insert_api_key(key_id, hash_api_key(plaintext), tenant_id=tenant_id, role=role)
    _audit(
        "auth.api_key.create",
        actor=user.get("key_id") or "system",
        target=key_id,
        details={"role": role},
        tenant_id=tenant_id,
    )
    return {"key_id": key_id, "api_key": plaintext, "role": role}


@app.get("/api/v1/auth/api-keys")
async def list_api_keys(user = Depends(require_admin)):
    """List API keys for the current tenant."""
    storage = get_storage()
    return storage.list_api_keys(tenant_id=user["tenant_id"])


@app.delete("/api/v1/auth/api-keys/{key_id}")
async def delete_api_key(key_id: str, user = Depends(require_admin)):
    """Deactivate an API key."""
    storage = get_storage()
    ok = storage.deactivate_api_key(key_id, tenant_id=user["tenant_id"])
    if not ok:
        raise HTTPException(status_code=404, detail="API key not found")
    _audit(
        "auth.api_key.revoke",
        actor=user.get("key_id") or "system",
        target=key_id,
        details={},
        tenant_id=user["tenant_id"],
    )
    return {"key_id": key_id, "revoked": True}


# --------------------------------------------------------------------------- #
# Audit chain verify
# --------------------------------------------------------------------------- #
@app.get("/api/v1/audit/verify")
async def audit_verify(user = Depends(require_viewer)):
    """Verify the integrity of the hash-chained audit log for the current tenant."""
    storage = get_storage()
    tenant_id = user["tenant_id"]
    entries = storage.list_audit(tenant_id=tenant_id, limit=10000)
    if not entries:
        return {"verified": True, "entries": 0, "message": "No audit entries"}

    # Walk the chain from oldest to newest, verifying each link.
    entries_sorted = sorted(
        entries, key=lambda e: (e["created_at"], e["id"])
    )
    import json

    prev_entry_hash = ""
    for entry in entries_sorted:
        details_raw = entry.get("details")
        details = json.loads(details_raw) if isinstance(details_raw, str) else (details_raw or {})
        expected = storage._compute_entry_hash(
            entry.get("prev_hash", ""),
            entry["action"],
            entry.get("actor"),
            entry.get("target"),
            details,
            tenant_id,
            entry["created_at"],
        )
        if expected != entry.get("entry_hash", ""):
            return {
                "verified": False,
                "entries": len(entries_sorted),
                "message": f"Hash mismatch at entry {entry.get('entry_hash')}",
                "failed_entry": entry.get("entry_hash"),
            }
        if entry.get("prev_hash", "") != prev_entry_hash:
            return {
                "verified": False,
                "entries": len(entries_sorted),
                "message": f"Chain break at entry {entry.get('entry_hash')}",
                "failed_entry": entry.get("entry_hash"),
            }
        prev_entry_hash = entry.get("entry_hash", "")

    return {
        "verified": True,
        "entries": len(entries_sorted),
        "message": "Hash chain intact",
        "last_entry_hash": entries_sorted[-1].get("entry_hash"),
    }


# --------------------------------------------------------------------------- #
# WebSocket alarm stream
# --------------------------------------------------------------------------- #
@app.websocket("/ws/alarms")
async def websocket_alarms(
    websocket: WebSocket,
    user = Depends(get_current_user),
):
    """Stream live alarms, circuit-breaker trips, and approval updates."""
    await manager.connect(websocket)
    try:
        while True:
            # Keep the connection open; clients can send ping/keepalive.
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
