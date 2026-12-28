"""Pydantic v2 schemas for ZeroWave: telemetry, risk, alarms, SOAR, approvals."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class AlarmTier(str, Enum):
    """Graduated alert tiers.  ORANGE and RED require correlated signals."""

    GREEN = "GREEN"
    YELLOW = "YELLOW"
    ORANGE = "ORANGE"
    RED = "RED"


class SOARActionType(str, Enum):
    RATE_LIMIT_IP = "rate_limit_ip"
    INCREASE_LOGGING = "increase_logging"
    FREEZE_ACCOUNT = "freeze_account"
    REVOKE_ADMIN_ROLE = "revoke_admin_role"


class SOARStatus(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    EXECUTED = "EXECUTED"
    REJECTED = "REJECTED"
    ROLLED_BACK = "ROLLED_BACK"


class Decision(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"


# --------------------------------------------------------------------------- #
# Input / telemetry
# --------------------------------------------------------------------------- #
class TelemetryEvent(BaseModel):
    """A single edge-layer telemetry observation."""

    model_config = ConfigDict(extra="ignore")

    event_id: str = Field(..., description="Unique event identifier")
    timestamp: datetime = Field(
        default_factory=datetime.utcnow, description="Event occurrence time"
    )
    source_ip: str = Field(..., description="Observing/source IP address")
    user_id: Optional[str] = Field(None, description="End-user identifier")
    account_id: Optional[str] = Field(None, description="Target account (if any)")
    endpoint: str = Field(..., description="Touched API / edge endpoint")
    status_code: int = Field(200, description="HTTP status code observed")
    amount: Optional[float] = Field(None, description="Transaction amount in ₹")
    currency: str = Field("INR", description="Transaction currency")
    is_off_hours: bool = Field(False, description="Outside business hours")
    is_admin_action: bool = Field(False, description="Administrative action")
    role_changed: bool = Field(False, description="Admin role was modified")
    asn: Optional[str] = Field(None, description="Autonomous system number")
    vendor_id: Optional[str] = Field(None, description="Third-party vendor identifier")
    bot_signature: Optional[str] = Field(None, description="Detected bot signature")
    failed_auth_count: int = Field(0, description="Consecutive failed authentications")
    approval_trail_present: bool = Field(
        True, description="Maker-checker approval trail present"
    )
    reconciliation_match: bool = Field(
        True, description="Reconciliation balances match"
    )
    session_id: Optional[str] = Field(None, description="Session identifier")


# --------------------------------------------------------------------------- #
# Scoring output
# --------------------------------------------------------------------------- #
class SignalDetail(BaseModel):
    """Individual anomaly signal with name, strength and reason."""

    model_config = ConfigDict(extra="ignore")

    name: str
    strength: float = Field(0.0, ge=0.0, le=1.0)
    active: bool = False
    reason: str = ""


class RiskScore(BaseModel):
    """Computed multi-signal risk assessment."""

    model_config = ConfigDict(extra="ignore")

    event_id: str
    confidence_score: float = Field(0.0, ge=0.0, le=1.0)
    tier: AlarmTier = AlarmTier.GREEN
    signals: List[SignalDetail] = Field(default_factory=list)
    correlated_signal_count: int = 0
    reasons: List[str] = Field(default_factory=list)
    escalatable: bool = Field(
        False,
        description="True when correlated signals justify ORANGE/RED escalation",
    )


# --------------------------------------------------------------------------- #
# SOAR / approvals
# --------------------------------------------------------------------------- #
class SOARAction(BaseModel):
    """A containment playbook action."""

    model_config = ConfigDict(extra="ignore")

    action_id: Optional[str] = None
    action_type: SOARActionType
    target: str = Field(..., description="IP / account / role being acted on")
    status: SOARStatus = SOARStatus.PENDING_APPROVAL
    tier: AlarmTier = AlarmTier.GREEN
    ttl_seconds: Optional[int] = None
    snapshot_id: Optional[str] = None
    lease_id: Optional[str] = None
    reason: str = ""
    executed_at: Optional[datetime] = None
    rolled_back_at: Optional[datetime] = None


class Approval(BaseModel):
    """Human-in-the-loop decision record for a high-risk SOAR action."""

    model_config = ConfigDict(extra="ignore")

    approval_id: Optional[str] = None
    action_id: str
    decision: Optional[Decision] = None
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


# --------------------------------------------------------------------------- #
# API request / response bodies
# --------------------------------------------------------------------------- #
class TelemetryRequest(BaseModel):
    events: List[TelemetryEvent] = Field(default_factory=list)


class TelemetryResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    processed: int
    alarms: List["AlarmResult"] = Field(default_factory=list)


class AlarmResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    event_id: str
    tier: AlarmTier
    confidence_score: float
    correlated_signal_count: int
    escalatable: bool
    signals: List[SignalDetail] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    soar_actions: List[SOARAction] = Field(default_factory=list)
    explanation: str = ""
    snapshot_id: Optional[str] = None
    shadow_mode: bool = False
    enforced: bool = False


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    decision: Decision
    decided_by: str = "operator"


class ApprovalItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    approval_id: str
    action_id: str
    action_type: str
    target: str
    status: SOARStatus
    decision: Optional[Decision] = None
    decided_by: Optional[str] = None
    decided_at: Optional[datetime] = None
    created_at: datetime


class StatusResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    shadow_mode: bool
    max_block_pct: float
    max_freeze_accounts: int
    ttl_seconds: int
    active_leases: int
    active_freezes: int
    pending_approvals: int
    allowlist_count: int


class RollbackResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    snapshot_id: str
    rolled_back: bool
    actions_reverted: int
    message: str


class ExpireTTLResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    expired_leases: int


# Forward reference resolution for pydantic v2
TelemetryResponse.model_rebuild()

