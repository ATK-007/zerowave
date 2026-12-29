"""Async webhook notifier for Slack / Discord / Teams / generic URLs.

Features:
  - Retry with exponential backoff
  - HMAC-SHA256 signing (WEBHOOK_SECRET)
  - Fire-and-forget delivery via asyncio task
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from typing import Optional

import httpx

logger = logging.getLogger("zerowave.notifiers")


class WebhookNotifier:
    """Send alert payloads to a webhook URL with retries and HMAC signing."""

    def __init__(
        self,
        url: str,
        secret: Optional[str] = None,
        max_retries: int = 3,
        base_delay: float = 1.0,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.secret = secret
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None

    async def _client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout)
        return self._client

    def _sign(self, body: bytes) -> str:
        if not self.secret:
            return ""
        return hmac.new(
            self.secret.encode("utf-8"), body, hashlib.sha256
        ).hexdigest()

    async def send(self, payload: dict) -> bool:
        """Send a payload with retry + exponential backoff. Returns True on success."""
        body = json.dumps(payload, default=str).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.secret:
            headers["X-ZeroWave-Signature"] = self._sign(body)

        delay = self.base_delay
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries):
            try:
                client = await self._client()
                resp = await client.post(self.url, content=body, headers=headers)
                if resp.status_code < 400:
                    logger.info("webhook.delivered status=%d url=%s", resp.status_code, self.url)
                    return True
                logger.warning(
                    "webhook.retry status=%d attempt=%d url=%s",
                    resp.status_code,
                    attempt + 1,
                    self.url,
                )
            except Exception as exc:  # httpx errors, DNS, etc.
                last_exc = exc
                logger.warning("webhook.retry error=%s attempt=%d url=%s", exc, attempt + 1, self.url)
            if attempt < self.max_retries - 1:
                await asyncio.sleep(delay)
                delay *= 2  # exponential backoff

        logger.error("webhook.failed attempts=%d url=%s last_error=%s", self.max_retries, self.url, last_exc)
        return False

    def send_nowait(self, payload: dict) -> None:
        """Fire-and-forget: schedule delivery without awaiting."""
        try:
            loop = asyncio.get_event_loop()
            loop.create_task(self.send(payload))
        except RuntimeError:
            # No event loop (e.g. called from sync code); run in a new loop.
            asyncio.run(self.send(payload))

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None


# Global notifier instance (configured via env in app.py).
_notifier: Optional[WebhookNotifier] = None


def configure_notifier(url: Optional[str], secret: Optional[str] = None) -> None:
    global _notifier
    if url:
        _notifier = WebhookNotifier(url=url, secret=secret)


def get_notifier() -> Optional[WebhookNotifier]:
    return _notifier
