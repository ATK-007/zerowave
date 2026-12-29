"""Integrations package: ingestors, notifiers, and WAF adapters."""

from zerowave.integrations.ingestors import ingest_nginx, ingest_generic_webhook
from zerowave.integrations.notifiers import WebhookNotifier
from zerowave.integrations.waf_stub import (
    BaseContainmentAdapter,
    DryRunContainmentAdapter,
    CloudflareContainmentAdapter,
)

__all__ = [
    "ingest_nginx",
    "ingest_generic_webhook",
    "WebhookNotifier",
    "BaseContainmentAdapter",
    "DryRunContainmentAdapter",
    "CloudflareContainmentAdapter",
]
