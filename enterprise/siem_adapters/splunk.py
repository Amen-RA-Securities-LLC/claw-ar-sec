"""
AR Security Suite - Splunk SIEM Adapter

Sends security events to Splunk via HTTP Event Collector (HEC).
"""

import ssl
import json
import asyncio
from typing import List, Optional
from datetime import datetime

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from core.siem_connector import SIEMAdapter, SIEMConfig, JSONFormatter
from core.audit_store import SecurityEvent


class SplunkAdapter(SIEMAdapter):
    """
    Adapter for Splunk HTTP Event Collector.

    Sends events to Splunk HEC endpoint with proper formatting
    and authentication.
    """

    def __init__(self, config: SIEMConfig):
        super().__init__(config)
        self._session: Optional["aiohttp.ClientSession"] = None
        self._formatter = JSONFormatter()

    async def _get_session(self) -> "aiohttp.ClientSession":
        """Get or create aiohttp session."""
        if not HAS_AIOHTTP:
            raise ImportError("aiohttp is required for Splunk integration")

        if self._session is None or self._session.closed:
            # Configure SSL
            ssl_context = None
            if self.config.tls_enabled:
                ssl_context = ssl.create_default_context()
                if not self.config.tls_verify:
                    ssl_context.check_hostname = False
                    ssl_context.verify_mode = ssl.CERT_NONE
                elif self.config.tls_cert_path:
                    ssl_context.load_cert_chain(self.config.tls_cert_path)

            connector = aiohttp.TCPConnector(ssl=ssl_context)

            # Get auth token
            token = self.get_auth_token()
            headers = {
                "Content-Type": "application/json",
            }
            if token:
                headers["Authorization"] = f"Splunk {token}"

            self._session = aiohttp.ClientSession(
                connector=connector,
                headers=headers,
            )

        return self._session

    def format_event(self, event: SecurityEvent) -> str:
        """Format event for Splunk HEC."""
        # Splunk HEC expects events wrapped in an envelope
        hec_event = {
            "time": self._parse_timestamp(event.timestamp),
            "sourcetype": "ar:security",
            "source": event.source,
            "event": {
                "event_type": event.event_type,
                "severity": event.severity,
                "source": event.source,
                "details": event.details,
                "session_id": event.session_id,
                "checksum": event.checksum,
            }
        }
        return json.dumps(hec_event)

    def _parse_timestamp(self, timestamp: str) -> float:
        """Parse timestamp to Unix epoch."""
        try:
            dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            return datetime.utcnow().timestamp()

    async def send_events(self, events: List[SecurityEvent]) -> bool:
        """Send events to Splunk HEC."""
        if not events:
            return True

        try:
            session = await self._get_session()

            # Format all events
            payload = "\n".join(self.format_event(e) for e in events)

            # Send with retry
            for attempt in range(self.config.retry_max_attempts):
                try:
                    async with session.post(
                        self.config.endpoint,
                        data=payload,
                        timeout=aiohttp.ClientTimeout(total=30),
                    ) as response:
                        if response.status == 200:
                            return True
                        elif response.status == 400:
                            # Bad request - don't retry
                            error_text = await response.text()
                            print(f"[AR Security] Splunk HEC error: {error_text}")
                            return False
                        elif response.status == 401:
                            # Auth error - don't retry
                            print("[AR Security] Splunk HEC authentication failed")
                            return False
                        else:
                            # Server error - retry
                            if attempt < self.config.retry_max_attempts - 1:
                                await asyncio.sleep(self.config.retry_backoff_seconds * (attempt + 1))
                            continue

                except asyncio.TimeoutError:
                    if attempt < self.config.retry_max_attempts - 1:
                        await asyncio.sleep(self.config.retry_backoff_seconds * (attempt + 1))
                    continue

            return False

        except Exception as e:
            print(f"[AR Security] Splunk adapter error: {e}")
            return False

    async def close(self) -> None:
        """Close the adapter and cleanup resources."""
        if self._session and not self._session.closed:
            await self._session.close()
