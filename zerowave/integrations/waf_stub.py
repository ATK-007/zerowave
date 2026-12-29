"""WAF containment adapters.

BaseContainmentAdapter defines the interface.  DryRunContainmentAdapter
logs actions without calling any external API (safe for testing).
CloudflareContainmentAdapter makes real Cloudflare API calls when
CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID are set.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Optional

logger = logging.getLogger("zerowave.waf")


class BaseContainmentAdapter(ABC):
    """Interface for WAF-level containment actions (block IP, etc.)."""

    @abstractmethod
    async def block_ip(self, ip: str, ttl_seconds: int = 3600) -> bool:
        """Block an IP address. Returns True on success."""

    @abstractmethod
    async def unblock_ip(self, ip: str) -> bool:
        """Remove an IP block. Returns True on success."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Return True if the WAF adapter is reachable."""


class DryRunContainmentAdapter(BaseContainmentAdapter):
    """Logs containment actions without calling any external API.

    Safe for local development, testing, and shadow mode.
    """

    async def block_ip(self, ip: str, ttl_seconds: int = 3600) -> bool:
        logger.info("waf.dryrun.block_ip ip=%s ttl=%ds", ip, ttl_seconds)
        return True

    async def unblock_ip(self, ip: str) -> bool:
        logger.info("waf.dryrun.unblock_ip ip=%s", ip)
        return True

    async def health_check(self) -> bool:
        return True


class CloudflareContainmentAdapter(BaseContainmentAdapter):
    """Cloudflare API-based IP block via Firewall Rules.

    Requires CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID.
    """

    def __init__(self, api_token: str, zone_id: str) -> None:
        self.api_token = api_token
        self.zone_id = zone_id
        self._base = f"https://api.cloudflare.com/client/v4/zones/{zone_id}"
        self._client: Optional[object] = None

    async def _client(self):
        import httpx

        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=10.0,
                headers={
                    "Authorization": f"Bearer {self.api_token}",
                    "Content-Type": "application/json",
                },
            )
        return self._client

    async def block_ip(self, ip: str, ttl_seconds: int = 3600) -> bool:
        try:
            client = await self._client()
            resp = await client.post(
                f"{self._base}/firewall/access_rules/rules",
                json={
                    "mode": "block",
                    "configuration": {"target": "ip", "value": ip},
                    "notes": f"ZeroWave auto-block ttl={ttl_seconds}s",
                },
            )
            return resp.status_code < 400
        except Exception as exc:  # pragma: no cover - network
            logger.error("waf.cloudflare.block_ip error=%s ip=%s", exc, ip)
            return False

    async def unblock_ip(self, ip: str) -> bool:
        try:
            client = await self._client()
            resp = await client.get(f"{self._base}/firewall/access_rules/rules")
            rules = resp.json().get("result", [])
            for rule in rules:
                conf = rule.get("configuration", {})
                if conf.get("value") == ip:
                    rule_id = rule["id"]
                    del_resp = await client.delete(f"{self._base}/firewall/access_rules/rules/{rule_id}")
                    return del_resp.status_code < 400
            return True  # not found = already unblocked
        except Exception as exc:  # pragma: no cover - network
            logger.error("waf.cloudflare.unblock_ip error=%s ip=%s", exc, ip)
            return False

    async def health_check(self) -> bool:
        try:
            client = await self._client()
            resp = await client.get(f"{self._base}/settings")
            return resp.status_code < 400
        except Exception:  # pragma: no cover - network
            return False


def get_waf_adapter() -> BaseContainmentAdapter:
    """Return the configured WAF adapter (DryRun by default)."""
    import os

    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    zone = os.environ.get("CLOUDFLARE_ZONE_ID")
    if token and zone:
        return CloudflareContainmentAdapter(token, zone)
    return DryRunContainmentAdapter()
