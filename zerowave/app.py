"""ZeroWave FastAPI application.

Endpoints:
  POST  /api/v1/telemetry
  GET   /api/v1/status
  GET   /api/v1/approvals
  POST  /api/v1/approvals/{id}/decision   (approve / reject)
  POST  /api/v1/rollback/{snapshot_id}
  POST  /api/v1/maintenance/expire-ttl
  POST  /api/v1/config/shadow-mode
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI, HTTPException, Path
from fastapi.responses import JSONResponse

from zerowave.config import get_settings, reset_settings
from zerowave.db import (
    expire_ttl_leases,
    get_active_leases,
    get_approvals,
    get_recent_telemetry,
    get_stats,
    init_schema,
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_schema()
    yield


app = FastAPI(
    title="ZeroWave",
    description="Predictive Banking Early-Warning Alarm & Guardrailed SOAR Containment Engine",
    version="1.0.0",
    lifespan=lifespan,
)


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


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/v1/telemetry", response_model=TelemetryResponse)
async def ingest_telemetry(request: TelemetryRequest) -> TelemetryResponse:
    """Ingest telemetry, score it, run guardrails + SOAR playbooks."""
    settings = get_settings()
    alarms: List = []

    for event in request.events:
        recent = get_recent_telemetry(source_ip=event.source_ip, window_seconds=3600, limit=200)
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

    return TelemetryResponse(processed=len(request.events), alarms=alarms)


@app.get("/api/v1/status", response_model=StatusResponse)
async def status() -> StatusResponse:
    settings = get_settings()
    stats = get_stats()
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
async def list_approvals() -> List[ApprovalItem]:
    rows = get_approvals()
    return [_approval_to_item(r) for r in rows]


@app.post("/api/v1/approvals/{approval_id}/decision")
async def decision_approval(
    approval_id: str = Path(..., description="Approval identifier"),
    req: ApprovalDecisionRequest = ...,
):
    """Approve or reject a staged high-risk SOAR action."""
    action = decide_and_execute(approval_id, req.decision, req.decided_by)
    if action is None:
        raise HTTPException(status_code=404, detail="Approval not found or already decided")
    return {
        "approval_id": approval_id,
        "decision": req.decision,
        "decided_by": req.decided_by,
        "executed": action.status == SOARStatus.EXECUTED,
        "action": action,
    }


@app.post("/api/v1/rollback/{snapshot_id}")
async def rollback(snapshot_id: str = Path(..., description="Snapshot identifier")):
    """1-click rollback of actions tied to a snapshot."""
    ok, reverted, message = gr_rollback(snapshot_id)
    if not ok:
        raise HTTPException(status_code=404, detail=message)
    return {"snapshot_id": snapshot_id, "rolled_back": ok, "actions_reverted": reverted, "message": message}


@app.post("/api/v1/maintenance/expire-ttl")
async def expire_ttl():
    """Expire all TTL leases past their TTL. Returns number expired."""
    n = expire_ttl_leases()
    return {"expired_leases": n}


@app.post("/api/v1/config/shadow-mode")
async def set_shadow_mode(enable: bool = Path(..., description="Enable or disable shadow mode")):
    """Toggle shadow mode at runtime (log-only vs enforcement)."""
    settings = get_settings()
    settings.SHADOW_MODE = bool(enable)
    reset_settings()
    return {"shadow_mode": settings.SHADOW_MODE, "message": "shadow mode updated"}
