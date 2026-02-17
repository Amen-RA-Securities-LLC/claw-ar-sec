"""
AR Security Suite - Audit Storage

SQLite-based audit event storage with retention management.
"""

import os
import json
import sqlite3
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, asdict
from enum import Enum
from contextlib import contextmanager


class EventType(Enum):
    """Security event types."""
    INJECTION_DETECTED = "INJECTION_DETECTED"
    INJECTION_BLOCKED = "INJECTION_BLOCKED"
    ANOMALY_DETECTED = "ANOMALY_DETECTED"
    ANOMALY_BLOCKED = "ANOMALY_BLOCKED"
    SANDBOX_CREATED = "SANDBOX_CREATED"
    SANDBOX_VIOLATION = "SANDBOX_VIOLATION"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    SESSION_START = "SESSION_START"
    SESSION_END = "SESSION_END"


class Severity(Enum):
    """Event severity levels."""
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5


@dataclass
class SecurityEvent:
    """Represents a security event for audit logging."""
    event_type: str
    severity: int
    source: str
    details: Dict[str, Any]
    session_id: Optional[str] = None
    timestamp: Optional[str] = None
    id: Optional[int] = None
    checksum: Optional[str] = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow().isoformat() + "Z"
        if self.checksum is None:
            self.checksum = self._compute_checksum()

    def _compute_checksum(self) -> str:
        """Compute SHA-256 checksum for integrity verification."""
        data = f"{self.timestamp}|{self.event_type}|{self.severity}|{self.source}|{json.dumps(self.details, sort_keys=True)}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)

    def to_json(self) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityEvent":
        """Create from dictionary."""
        return cls(**data)


class AuditStore:
    """SQLite-based audit event storage."""

    SCHEMA_VERSION = 1

    CREATE_TABLES_SQL = """
    CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER PRIMARY KEY
    );

    CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity INTEGER NOT NULL,
        source TEXT NOT NULL,
        details TEXT NOT NULL,
        session_id TEXT,
        checksum TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
    CREATE INDEX IF NOT EXISTS idx_events_session ON security_events(session_id);
    """

    def __init__(self, db_path: Optional[str] = None, retention_days: int = 7):
        """
        Initialize audit store.

        Args:
            db_path: Path to SQLite database. Defaults to ~/.ar-security/audit.db
            retention_days: Number of days to retain events.
        """
        if db_path is None:
            db_path = os.path.expanduser("~/.ar-security/audit.db")

        self.db_path = Path(db_path)
        self.retention_days = retention_days

        # Ensure directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        # Initialize database
        self._init_db()

    @contextmanager
    def _get_connection(self):
        """Get a database connection context manager."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        """Initialize database schema."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.executescript(self.CREATE_TABLES_SQL)

            # Check/set schema version
            cursor.execute("SELECT version FROM schema_version LIMIT 1")
            row = cursor.fetchone()
            if row is None:
                cursor.execute("INSERT INTO schema_version (version) VALUES (?)",
                             (self.SCHEMA_VERSION,))

    def log_event(self, event: SecurityEvent) -> int:
        """
        Log a security event.

        Args:
            event: SecurityEvent to log.

        Returns:
            Event ID.
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO security_events
                (timestamp, event_type, severity, source, details, session_id, checksum)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                event.timestamp,
                event.event_type,
                event.severity,
                event.source,
                json.dumps(event.details),
                event.session_id,
                event.checksum,
            ))
            return cursor.lastrowid

    def get_events(
        self,
        event_type: Optional[str] = None,
        severity_min: Optional[int] = None,
        session_id: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> List[SecurityEvent]:
        """
        Query security events.

        Args:
            event_type: Filter by event type.
            severity_min: Minimum severity level.
            session_id: Filter by session ID.
            since: Events after this time.
            until: Events before this time.
            limit: Maximum events to return.
            offset: Offset for pagination.

        Returns:
            List of SecurityEvent objects.
        """
        query = "SELECT * FROM security_events WHERE 1=1"
        params = []

        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)

        if severity_min:
            query += " AND severity >= ?"
            params.append(severity_min)

        if session_id:
            query += " AND session_id = ?"
            params.append(session_id)

        if since:
            query += " AND timestamp >= ?"
            params.append(since.isoformat())

        if until:
            query += " AND timestamp <= ?"
            params.append(until.isoformat())

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()

        events = []
        for row in rows:
            events.append(SecurityEvent(
                id=row["id"],
                timestamp=row["timestamp"],
                event_type=row["event_type"],
                severity=row["severity"],
                source=row["source"],
                details=json.loads(row["details"]),
                session_id=row["session_id"],
                checksum=row["checksum"],
            ))

        return events

    def get_event_by_id(self, event_id: int) -> Optional[SecurityEvent]:
        """Get a single event by ID."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM security_events WHERE id = ?", (event_id,))
            row = cursor.fetchone()

        if row is None:
            return None

        return SecurityEvent(
            id=row["id"],
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            severity=row["severity"],
            source=row["source"],
            details=json.loads(row["details"]),
            session_id=row["session_id"],
            checksum=row["checksum"],
        )

    def get_event_counts(
        self,
        since: Optional[datetime] = None,
        group_by: str = "event_type",
    ) -> Dict[str, int]:
        """
        Get event counts grouped by field.

        Args:
            since: Count events after this time.
            group_by: Field to group by (event_type, severity, source).

        Returns:
            Dictionary of counts.
        """
        if group_by not in ("event_type", "severity", "source"):
            raise ValueError(f"Invalid group_by field: {group_by}")

        query = f"SELECT {group_by}, COUNT(*) as count FROM security_events"
        params = []

        if since:
            query += " WHERE timestamp >= ?"
            params.append(since.isoformat())

        query += f" GROUP BY {group_by}"

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()

        return {row[group_by]: row["count"] for row in rows}

    def cleanup_old_events(self) -> int:
        """
        Remove events older than retention period.

        Returns:
            Number of events deleted.
        """
        cutoff = datetime.utcnow() - timedelta(days=self.retention_days)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM security_events WHERE timestamp < ?",
                (cutoff.isoformat(),)
            )
            return cursor.rowcount

    def export_events(
        self,
        filepath: str,
        since: Optional[datetime] = None,
        format: str = "json",
    ) -> int:
        """
        Export events to file.

        Args:
            filepath: Output file path.
            since: Export events after this time.
            format: Output format (json, csv).

        Returns:
            Number of events exported.
        """
        events = self.get_events(since=since, limit=100000)

        if format == "json":
            with open(filepath, "w") as f:
                json.dump([e.to_dict() for e in events], f, indent=2)
        elif format == "csv":
            import csv
            with open(filepath, "w", newline="") as f:
                if events:
                    writer = csv.DictWriter(f, fieldnames=events[0].to_dict().keys())
                    writer.writeheader()
                    for event in events:
                        row = event.to_dict()
                        row["details"] = json.dumps(row["details"])
                        writer.writerow(row)
        else:
            raise ValueError(f"Unsupported format: {format}")

        return len(events)

    def verify_integrity(self) -> List[int]:
        """
        Verify checksum integrity of all events.

        Returns:
            List of event IDs with invalid checksums.
        """
        invalid_ids = []

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM security_events")
            rows = cursor.fetchall()

        for row in rows:
            event = SecurityEvent(
                timestamp=row["timestamp"],
                event_type=row["event_type"],
                severity=row["severity"],
                source=row["source"],
                details=json.loads(row["details"]),
                session_id=row["session_id"],
            )
            expected_checksum = event._compute_checksum()

            if row["checksum"] != expected_checksum:
                invalid_ids.append(row["id"])

        return invalid_ids

    def get_statistics(self) -> Dict[str, Any]:
        """Get audit store statistics."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Total events
            cursor.execute("SELECT COUNT(*) FROM security_events")
            total = cursor.fetchone()[0]

            # Events by severity
            cursor.execute("""
                SELECT severity, COUNT(*) as count
                FROM security_events
                GROUP BY severity
            """)
            by_severity = {row["severity"]: row["count"] for row in cursor.fetchall()}

            # Recent events (last 24h)
            cutoff = (datetime.utcnow() - timedelta(hours=24)).isoformat()
            cursor.execute(
                "SELECT COUNT(*) FROM security_events WHERE timestamp >= ?",
                (cutoff,)
            )
            recent = cursor.fetchone()[0]

            # Database size
            db_size = self.db_path.stat().st_size if self.db_path.exists() else 0

        return {
            "total_events": total,
            "events_by_severity": by_severity,
            "events_last_24h": recent,
            "database_size_bytes": db_size,
            "retention_days": self.retention_days,
        }
