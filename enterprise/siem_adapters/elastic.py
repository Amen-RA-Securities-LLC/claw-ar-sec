"""
AR Security Suite - Elastic SIEM Adapter

Sends security events to Elastic Security using the ECS format.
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

from core.siem_connector import SIEMAdapter, SIEMConfig
from core.audit_store import SecurityEvent


class ElasticAdapter(SIEMAdapter):
    """
    Adapter for Elastic Security / Elasticsearch.

    Sends events in Elastic Common Schema (ECS) format.
    """

    def __init__(self, config: SIEMConfig):
        super().__init__(config)
        self._session: Optional["aiohttp.ClientSession"] = None

    async def _get_session(self) -> "aiohttp.ClientSession":
        """Get or create aiohttp session."""
        if not HAS_AIOHTTP:
            raise ImportError("aiohttp is required for Elastic integration")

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

            # Get auth
            headers = {
                "Content-Type": "application/json",
            }

            token = self.get_auth_token()
            if token:
                if self.config.auth_type == "basic":
                    import base64
                    headers["Authorization"] = f"Basic {base64.b64encode(token.encode()).decode()}"
                else:
                    headers["Authorization"] = f"ApiKey {token}"

            self._session = aiohttp.ClientSession(
                connector=connector,
                headers=headers,
            )

        return self._session

    def format_event(self, event: SecurityEvent) -> str:
        """Format event in Elastic Common Schema (ECS)."""
        # Map severity to ECS severity levels
        severity_map = {
            1: "informational",
            2: "low",
            3: "medium",
            4: "high",
            5: "critical",
        }

        # Build ECS document
        ecs_event = {
            "@timestamp": event.timestamp,
            "event": {
                "kind": "alert",
                "category": ["intrusion_detection"],
                "type": ["info"],
                "action": event.event_type.lower().replace("_", "-"),
                "severity": event.severity,
                "risk_score": self._calculate_risk_score(event),
                "module": "ar-security",
                "dataset": "ar-security.audit",
            },
            "rule": {
                "name": event.event_type,
                "category": event.source,
            },
            "agent": {
                "type": "ar-security",
                "version": "1.0.0",
            },
            "message": self._build_message(event),
            "tags": ["ar-security", event.source],
            "ar_security": {
                "event_type": event.event_type,
                "source": event.source,
                "session_id": event.session_id,
                "checksum": event.checksum,
                "details": event.details,
            },
        }

        # Add severity name
        ecs_event["event"]["severity_name"] = severity_map.get(event.severity, "unknown")

        return json.dumps(ecs_event)

    def _calculate_risk_score(self, event: SecurityEvent) -> int:
        """Calculate risk score (0-100) for ECS."""
        base_scores = {
            1: 10,
            2: 25,
            3: 50,
            4: 75,
            5: 100,
        }

        score = base_scores.get(event.severity, 50)

        # Adjust based on details
        details = event.details
        if isinstance(details, dict):
            if details.get("score"):
                # Use actual detection score if available
                score = min(int(details["score"]), 100)

        return score

    def _build_message(self, event: SecurityEvent) -> str:
        """Build human-readable message."""
        details = event.details
        msg_parts = [f"AR Security: {event.event_type.replace('_', ' ')}"]

        if isinstance(details, dict):
            if "description" in details:
                msg_parts.append(details["description"])
            elif "risk_level" in details:
                msg_parts.append(f"Risk: {details['risk_level']}")

        return " - ".join(msg_parts)

    async def send_events(self, events: List[SecurityEvent]) -> bool:
        """Send events to Elasticsearch."""
        if not events:
            return True

        try:
            session = await self._get_session()

            # Build bulk request
            # Elastic bulk format: action\ndoc\naction\ndoc\n
            bulk_body = ""
            for event in events:
                # Index action
                action = json.dumps({
                    "index": {
                        "_index": "ar-security-events",
                    }
                })
                doc = self.format_event(event)
                bulk_body += f"{action}\n{doc}\n"

            # Determine endpoint
            endpoint = self.config.endpoint
            if not endpoint.endswith("/_bulk"):
                endpoint = endpoint.rstrip("/") + "/_bulk"

            # Send with retry
            for attempt in range(self.config.retry_max_attempts):
                try:
                    async with session.post(
                        endpoint,
                        data=bulk_body,
                        headers={"Content-Type": "application/x-ndjson"},
                        timeout=aiohttp.ClientTimeout(total=30),
                    ) as response:
                        if response.status == 200:
                            result = await response.json()
                            if result.get("errors"):
                                # Some items failed
                                failed = sum(1 for item in result.get("items", [])
                                            if item.get("index", {}).get("error"))
                                print(f"[AR Security] Elastic bulk: {len(events) - failed}/{len(events)} succeeded")
                            return True
                        elif response.status == 401:
                            print("[AR Security] Elastic authentication failed")
                            return False
                        else:
                            if attempt < self.config.retry_max_attempts - 1:
                                await asyncio.sleep(self.config.retry_backoff_seconds * (attempt + 1))
                            continue

                except asyncio.TimeoutError:
                    if attempt < self.config.retry_max_attempts - 1:
                        await asyncio.sleep(self.config.retry_backoff_seconds * (attempt + 1))
                    continue

            return False

        except Exception as e:
            print(f"[AR Security] Elastic adapter error: {e}")
            return False

    async def close(self) -> None:
        """Close the adapter and cleanup resources."""
        if self._session and not self._session.closed:
            await self._session.close()
