"""
AR Security Suite - Syslog SIEM Adapter

Sends security events via syslog protocol (RFC 5424).
"""

import socket
import asyncio
from typing import List, Optional

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from core.siem_connector import SIEMAdapter, SIEMConfig, SyslogFormatter
from core.audit_store import SecurityEvent


class SyslogAdapter(SIEMAdapter):
    """
    Adapter for syslog servers.

    Sends events in RFC 5424 format via UDP or TCP.
    """

    def __init__(self, config: SIEMConfig):
        super().__init__(config)
        self._socket: Optional[socket.socket] = None
        self._protocol = "udp"
        self._host = ""
        self._port = 514
        self._parse_endpoint()

    def _parse_endpoint(self) -> None:
        """Parse endpoint into host and port."""
        endpoint = self.config.endpoint

        # Handle protocol prefix
        if endpoint.startswith("tcp://"):
            self._protocol = "tcp"
            endpoint = endpoint[6:]
        elif endpoint.startswith("udp://"):
            self._protocol = "udp"
            endpoint = endpoint[6:]

        # Parse host:port
        if ":" in endpoint:
            host, port_str = endpoint.rsplit(":", 1)
            self._host = host
            try:
                self._port = int(port_str)
            except ValueError:
                self._port = 514
        else:
            self._host = endpoint
            self._port = 514

    def _get_socket(self) -> socket.socket:
        """Get or create socket."""
        if self._socket is None:
            if self._protocol == "tcp":
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._socket.connect((self._host, self._port))
            else:
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        return self._socket

    def format_event(self, event: SecurityEvent) -> str:
        """Format event as RFC 5424 syslog message."""
        return SyslogFormatter.format(event)

    async def send_events(self, events: List[SecurityEvent]) -> bool:
        """Send events via syslog."""
        if not events:
            return True

        try:
            sock = self._get_socket()

            for event in events:
                message = self.format_event(event)
                encoded = message.encode("utf-8")

                if self._protocol == "tcp":
                    # TCP: send with length prefix or newline terminator
                    sock.sendall(encoded + b"\n")
                else:
                    # UDP: send datagram
                    sock.sendto(encoded, (self._host, self._port))

                # Small delay to avoid flooding
                await asyncio.sleep(0.001)

            return True

        except Exception as e:
            print(f"[AR Security] Syslog adapter error: {e}")
            # Reset socket on error
            self._socket = None
            return False

    async def close(self) -> None:
        """Close the adapter and cleanup resources."""
        if self._socket:
            try:
                self._socket.close()
            except Exception:
                pass
            self._socket = None
