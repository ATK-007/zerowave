"""Ingestors — normalize real gateway/WAF logs into TelemetryEvent.

Endpoints:
  POST /api/v1/ingest/nginx        — parse nginx access log lines
  POST /api/v1/ingest/generic-webhook — normalize arbitrary JSON webhook payloads
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from fastapi import HTTPException
from zerowave.models import TelemetryEvent

# Common nginx access log format:
# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
_NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)" '
    r'(?P<status>\d+) (?P<size>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)


def _parse_nginx_time(raw: str) -> datetime:
    """Parse nginx time format: 01/Mar/2024:12:34:56 +0000"""
    try:
        return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return datetime.now(timezone.utc)


def ingest_nginx(lines: list[str], source_ip: Optional[str] = None) -> list[TelemetryEvent]:
    """Parse nginx access log lines into TelemetryEvent objects.

    Each line is expected in the combined log format.  The source_ip
    override (when provided) tags every event with the given IP, useful
    when the logs are forwarded through a proxy.
    """
    events: list[TelemetryEvent] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        m = _NGINX_RE.match(line)
        if not m:
            continue
        status = int(m.group("status"))
        path = m.group("path")
        ip = source_ip or m.group("ip")
        events.append(
            TelemetryEvent(
                event_id=f"nginx-{abs(hash(line)) % 10**8:08x}",
                timestamp=_parse_nginx_time(m.group("time")),
                source_ip=ip,
                endpoint=path,
                status_code=status,
                failed_auth_count=1 if status in (401, 403) else 0,
            )
        )
    return events


def ingest_generic_webhook(
    payload: dict,
    source_ip: Optional[str] = None,
    default_endpoint: str = "/webhook",
) -> TelemetryEvent:
    """Normalize an arbitrary JSON webhook payload into a TelemetryEvent.

    Known fields are mapped directly; unknown fields are ignored.
    """
    return TelemetryEvent(
        event_id=str(payload.get("event_id") or payload.get("id") or "webhook-unknown"),
        timestamp=datetime.fromisoformat(payload["timestamp"])
        if payload.get("timestamp")
        else datetime.now(timezone.utc),
        source_ip=source_ip or payload.get("source_ip") or payload.get("client_ip") or "0.0.0.0",  # noqa: S104
        user_id=payload.get("user_id"),
        account_id=payload.get("account_id"),
        endpoint=payload.get("endpoint") or default_endpoint,
        status_code=int(payload.get("status_code", 200)),
        amount=payload.get("amount"),
        currency=payload.get("currency", "INR"),
        is_off_hours=bool(payload.get("is_off_hours", False)),
        is_admin_action=bool(payload.get("is_admin_action", False)),
        role_changed=bool(payload.get("role_changed", False)),
        asn=payload.get("asn"),
        vendor_id=payload.get("vendor_id"),
        bot_signature=payload.get("bot_signature"),
        failed_auth_count=int(payload.get("failed_auth_count", 0)),
        approval_trail_present=bool(payload.get("approval_trail_present", True)),
        reconciliation_match=bool(payload.get("reconciliation_match", True)),
        session_id=payload.get("session_id"),
    )
