"""
AR Security Suite - SIEM Connector

Connects to enterprise SIEM systems for real-time event streaming.
"""

import os
import json
import asyncio
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from enum import Enum

from .audit_store import SecurityEvent


class SIEMFormat(Enum):
    """Supported SIEM event formats."""
    CEF = "cef"      # Common Event Format
    LEEF = "leef"    # Log Event Extended Format (IBM QRadar)
    JSON = "json"    # Generic JSON
    SYSLOG = "syslog"  # RFC 5424


@dataclass
class SIEMConfig:
    """Configuration for SIEM connection."""
    adapter: str
    endpoint: str
    format: SIEMFormat
    batch_size: int = 100
    flush_interval: int = 30
    tls_enabled: bool = True
    tls_verify: bool = True
    tls_cert_path: Optional[str] = None
    auth_type: Optional[str] = None
    auth_token_env: str = "AR_SIEM_TOKEN"
    retry_max_attempts: int = 3
    retry_backoff_seconds: int = 5


class SIEMAdapter(ABC):
    """Base class for SIEM adapters."""

    def __init__(self, config: SIEMConfig):
        self.config = config
        self._buffer: List[SecurityEvent] = []
        self._last_flush = datetime.utcnow()

    @abstractmethod
    async def send_events(self, events: List[SecurityEvent]) -> bool:
        """Send events to SIEM. Returns success status."""
        pass

    @abstractmethod
    def format_event(self, event: SecurityEvent) -> str:
        """Format event for SIEM."""
        pass

    def get_auth_token(self) -> Optional[str]:
        """Get authentication token from environment."""
        return os.environ.get(self.config.auth_token_env)

    async def buffer_event(self, event: SecurityEvent) -> None:
        """Add event to buffer and flush if needed."""
        self._buffer.append(event)

        # Check if we should flush
        if len(self._buffer) >= self.config.batch_size:
            await self.flush()
        elif (datetime.utcnow() - self._last_flush).seconds >= self.config.flush_interval:
            await self.flush()

    async def flush(self) -> bool:
        """Flush buffered events to SIEM."""
        if not self._buffer:
            return True

        events_to_send = self._buffer.copy()
        self._buffer.clear()
        self._last_flush = datetime.utcnow()

        return await self.send_events(events_to_send)


class CEFFormatter:
    """Formats events in Common Event Format."""

    VENDOR = "AR Security"
    PRODUCT = "AR Audit"
    VERSION = "1.0"

    SEVERITY_MAP = {
        1: 1,  # INFO -> Low
        2: 3,  # LOW -> Low
        3: 5,  # MEDIUM -> Medium
        4: 7,  # HIGH -> High
        5: 10,  # CRITICAL -> Very-High
    }

    @classmethod
    def format(cls, event: SecurityEvent) -> str:
        """Format event as CEF string."""
        severity = cls.SEVERITY_MAP.get(event.severity, 5)

        # Build extension fields
        extensions = [
            f"rt={event.timestamp}",
            f"src={event.source}",
        ]

        if event.session_id:
            extensions.append(f"cs1={event.session_id}")
            extensions.append("cs1Label=SessionID")

        # Add details as custom fields
        details = event.details
        if isinstance(details, dict):
            if "score" in details:
                extensions.append(f"cn1={details['score']}")
                extensions.append("cn1Label=RiskScore")
            if "risk_level" in details:
                extensions.append(f"cs2={details['risk_level']}")
                extensions.append("cs2Label=RiskLevel")
            if "description" in details:
                # Escape special characters for CEF
                desc = details["description"].replace("\\", "\\\\").replace("=", "\\=")
                extensions.append(f"msg={desc}")

        ext_str = " ".join(extensions)

        # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        return f"CEF:0|{cls.VENDOR}|{cls.PRODUCT}|{cls.VERSION}|{event.event_type}|{event.event_type.replace('_', ' ').title()}|{severity}|{ext_str}"


class LEEFFormatter:
    """Formats events in Log Event Extended Format."""

    VENDOR = "AR Security"
    PRODUCT = "AR Audit"
    VERSION = "1.0"

    @classmethod
    def format(cls, event: SecurityEvent) -> str:
        """Format event as LEEF string."""
        # LEEF format: LEEF:Version|Vendor|Product|Version|EventID|
        header = f"LEEF:2.0|{cls.VENDOR}|{cls.PRODUCT}|{cls.VERSION}|{event.event_type}|"

        # Build attributes
        attrs = [
            f"devTime={event.timestamp}",
            f"src={event.source}",
            f"sev={event.severity}",
        ]

        if event.session_id:
            attrs.append(f"sessionId={event.session_id}")

        details = event.details
        if isinstance(details, dict):
            for key, value in details.items():
                if isinstance(value, (str, int, float, bool)):
                    attrs.append(f"{key}={value}")

        return header + "\t".join(attrs)


class JSONFormatter:
    """Formats events as JSON."""

    @classmethod
    def format(cls, event: SecurityEvent) -> str:
        """Format event as JSON string."""
        return json.dumps({
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "severity": event.severity,
            "severity_name": cls._severity_name(event.severity),
            "source": event.source,
            "details": event.details,
            "session_id": event.session_id,
            "checksum": event.checksum,
            "ar_security_version": "1.0.0",
        })

    @staticmethod
    def _severity_name(severity: int) -> str:
        names = {1: "INFO", 2: "LOW", 3: "MEDIUM", 4: "HIGH", 5: "CRITICAL"}
        return names.get(severity, "UNKNOWN")


class SyslogFormatter:
    """Formats events as RFC 5424 syslog."""

    FACILITY = 4  # security/authorization
    APP_NAME = "ar-security"

    SEVERITY_MAP = {
        1: 6,  # INFO -> Informational
        2: 5,  # LOW -> Notice
        3: 4,  # MEDIUM -> Warning
        4: 3,  # HIGH -> Error
        5: 2,  # CRITICAL -> Critical
    }

    @classmethod
    def format(cls, event: SecurityEvent) -> str:
        """Format event as RFC 5424 syslog message."""
        severity = cls.SEVERITY_MAP.get(event.severity, 6)
        priority = cls.FACILITY * 8 + severity

        # Parse timestamp
        timestamp = event.timestamp
        if not timestamp.endswith("Z"):
            timestamp += "Z"

        hostname = os.uname().nodename if hasattr(os, 'uname') else "-"
        procid = str(os.getpid())
        msgid = event.event_type

        # Structured data
        sd_params = [
            f'source="{event.source}"',
            f'severity="{event.severity}"',
        ]
        if event.session_id:
            sd_params.append(f'session="{event.session_id}"')

        structured_data = f"[ar-security {' '.join(sd_params)}]"

        # Message
        msg = json.dumps(event.details)

        # RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
        return f"<{priority}>1 {timestamp} {hostname} {cls.APP_NAME} {procid} {msgid} {structured_data} {msg}"


class SIEMConnector:
    """
    Main connector for SIEM integration.

    Manages adapter lifecycle and event streaming.
    """

    def __init__(self, config: SIEMConfig):
        """Initialize SIEM connector."""
        self.config = config
        self._adapter: Optional[SIEMAdapter] = None
        self._running = False
        self._flush_task: Optional[asyncio.Task] = None

    def _get_formatter(self):
        """Get formatter for configured format."""
        formatters = {
            SIEMFormat.CEF: CEFFormatter,
            SIEMFormat.LEEF: LEEFFormatter,
            SIEMFormat.JSON: JSONFormatter,
            SIEMFormat.SYSLOG: SyslogFormatter,
        }
        return formatters.get(self.config.format, JSONFormatter)

    async def _create_adapter(self) -> SIEMAdapter:
        """Create adapter based on configuration."""
        # Import adapters dynamically
        if self.config.adapter == "splunk":
            from ..enterprise.siem_adapters.splunk import SplunkAdapter
            return SplunkAdapter(self.config)
        elif self.config.adapter == "elastic":
            from ..enterprise.siem_adapters.elastic import ElasticAdapter
            return ElasticAdapter(self.config)
        elif self.config.adapter == "sentinel":
            # Sentinel uses same format as generic HTTP
            from ..enterprise.siem_adapters.splunk import SplunkAdapter
            return SplunkAdapter(self.config)
        elif self.config.adapter == "syslog":
            from ..enterprise.siem_adapters.syslog import SyslogAdapter
            return SyslogAdapter(self.config)
        else:
            raise ValueError(f"Unknown SIEM adapter: {self.config.adapter}")

    async def start(self) -> None:
        """Start the SIEM connector."""
        if self._running:
            return

        self._adapter = await self._create_adapter()
        self._running = True

        # Start periodic flush task
        self._flush_task = asyncio.create_task(self._periodic_flush())

    async def stop(self) -> None:
        """Stop the SIEM connector and flush remaining events."""
        self._running = False

        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass

        if self._adapter:
            await self._adapter.flush()

    async def send_event(self, event: SecurityEvent) -> None:
        """Send a single event to SIEM."""
        if not self._running or not self._adapter:
            return

        await self._adapter.buffer_event(event)

    async def send_events(self, events: List[SecurityEvent]) -> None:
        """Send multiple events to SIEM."""
        for event in events:
            await self.send_event(event)

    async def _periodic_flush(self) -> None:
        """Periodically flush buffered events."""
        while self._running:
            await asyncio.sleep(self.config.flush_interval)
            if self._adapter:
                await self._adapter.flush()

    def format_event(self, event: SecurityEvent) -> str:
        """Format an event using configured format."""
        formatter = self._get_formatter()
        return formatter.format(event)

    @staticmethod
    def create_from_config(config_dict: Dict[str, Any]) -> "SIEMConnector":
        """Create connector from configuration dictionary."""
        siem_config = SIEMConfig(
            adapter=config_dict.get("adapter", ""),
            endpoint=config_dict.get("endpoint", ""),
            format=SIEMFormat(config_dict.get("format", "json")),
            batch_size=config_dict.get("batch_size", 100),
            flush_interval=config_dict.get("flush_interval", 30),
            tls_enabled=config_dict.get("tls", {}).get("enabled", True),
            tls_verify=config_dict.get("tls", {}).get("verify", True),
            tls_cert_path=config_dict.get("tls", {}).get("cert_path"),
            auth_type=config_dict.get("auth", {}).get("type"),
            auth_token_env=config_dict.get("auth", {}).get("token_env", "AR_SIEM_TOKEN"),
            retry_max_attempts=config_dict.get("retry", {}).get("max_attempts", 3),
            retry_backoff_seconds=config_dict.get("retry", {}).get("backoff_seconds", 5),
        )
        return SIEMConnector(siem_config)
