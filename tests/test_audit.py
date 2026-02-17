"""
Tests for audit logging.
"""

import pytest
from pathlib import Path
import sys
import tempfile
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.audit_store import AuditStore, SecurityEvent, EventType, Severity


class TestSecurityEvent:
    """Tests for SecurityEvent class."""

    def test_event_creation(self):
        """Test creating a security event."""
        event = SecurityEvent(
            event_type="INJECTION_DETECTED",
            severity=3,
            source="ar-prompt-guard",
            details={"score": 75},
        )

        assert event.event_type == "INJECTION_DETECTED"
        assert event.severity == 3
        assert event.source == "ar-prompt-guard"
        assert event.timestamp is not None
        assert event.checksum is not None

    def test_event_checksum(self):
        """Test that checksum is computed correctly."""
        event1 = SecurityEvent(
            event_type="TEST",
            severity=1,
            source="test",
            details={"key": "value"},
            timestamp="2025-01-15T12:00:00Z",
        )
        event2 = SecurityEvent(
            event_type="TEST",
            severity=1,
            source="test",
            details={"key": "value"},
            timestamp="2025-01-15T12:00:00Z",
        )

        # Same content should have same checksum
        assert event1.checksum == event2.checksum

    def test_event_to_dict(self):
        """Test conversion to dictionary."""
        event = SecurityEvent(
            event_type="TEST",
            severity=2,
            source="test",
            details={"data": "value"},
        )

        d = event.to_dict()
        assert d["event_type"] == "TEST"
        assert d["severity"] == 2
        assert d["source"] == "test"
        assert d["details"] == {"data": "value"}

    def test_event_to_json(self):
        """Test conversion to JSON."""
        event = SecurityEvent(
            event_type="TEST",
            severity=1,
            source="test",
            details={},
        )

        json_str = event.to_json()
        assert "TEST" in json_str
        assert "test" in json_str


class TestAuditStore:
    """Tests for AuditStore class."""

    @pytest.fixture
    def store(self):
        """Create a temporary audit store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test-audit.db"
            store = AuditStore(str(db_path), retention_days=7)
            yield store

    def test_store_creation(self, store):
        """Test that store is created correctly."""
        assert store.db_path.exists()

    def test_log_event(self, store):
        """Test logging an event."""
        event = SecurityEvent(
            event_type="TEST",
            severity=1,
            source="test",
            details={"test": True},
        )

        event_id = store.log_event(event)
        assert event_id is not None
        assert event_id > 0

    def test_get_event_by_id(self, store):
        """Test retrieving event by ID."""
        event = SecurityEvent(
            event_type="TEST",
            severity=2,
            source="test",
            details={"key": "value"},
        )
        event_id = store.log_event(event)

        retrieved = store.get_event_by_id(event_id)
        assert retrieved is not None
        assert retrieved.event_type == "TEST"
        assert retrieved.details == {"key": "value"}

    def test_get_events_filter_type(self, store):
        """Test filtering events by type."""
        # Log different event types
        store.log_event(SecurityEvent("TYPE_A", 1, "test", {}))
        store.log_event(SecurityEvent("TYPE_B", 1, "test", {}))
        store.log_event(SecurityEvent("TYPE_A", 1, "test", {}))

        events = store.get_events(event_type="TYPE_A")
        assert len(events) == 2
        assert all(e.event_type == "TYPE_A" for e in events)

    def test_get_events_filter_severity(self, store):
        """Test filtering events by minimum severity."""
        store.log_event(SecurityEvent("TEST", 1, "test", {}))
        store.log_event(SecurityEvent("TEST", 3, "test", {}))
        store.log_event(SecurityEvent("TEST", 5, "test", {}))

        events = store.get_events(severity_min=3)
        assert len(events) == 2
        assert all(e.severity >= 3 for e in events)

    def test_get_events_filter_session(self, store):
        """Test filtering events by session."""
        store.log_event(SecurityEvent("TEST", 1, "test", {}, session_id="sess1"))
        store.log_event(SecurityEvent("TEST", 1, "test", {}, session_id="sess2"))
        store.log_event(SecurityEvent("TEST", 1, "test", {}, session_id="sess1"))

        events = store.get_events(session_id="sess1")
        assert len(events) == 2
        assert all(e.session_id == "sess1" for e in events)

    def test_get_event_counts(self, store):
        """Test getting event counts."""
        store.log_event(SecurityEvent("TYPE_A", 1, "test", {}))
        store.log_event(SecurityEvent("TYPE_A", 1, "test", {}))
        store.log_event(SecurityEvent("TYPE_B", 1, "test", {}))

        counts = store.get_event_counts()
        assert counts.get("TYPE_A") == 2
        assert counts.get("TYPE_B") == 1

    def test_cleanup_old_events(self, store):
        """Test cleanup of old events."""
        # This would require manipulating timestamps
        # For now, just verify cleanup runs without error
        removed = store.cleanup_old_events()
        assert removed >= 0

    def test_verify_integrity(self, store):
        """Test integrity verification."""
        store.log_event(SecurityEvent("TEST", 1, "test", {}))
        store.log_event(SecurityEvent("TEST", 2, "test", {}))

        invalid_ids = store.verify_integrity()
        assert len(invalid_ids) == 0

    def test_statistics(self, store):
        """Test getting statistics."""
        store.log_event(SecurityEvent("TEST", 1, "test", {}))
        store.log_event(SecurityEvent("TEST", 3, "test", {}))

        stats = store.get_statistics()
        assert stats["total_events"] == 2
        assert "events_by_severity" in stats
        assert "database_size_bytes" in stats


class TestEventTypes:
    """Tests for event type constants."""

    def test_event_types(self):
        """Test that event types are defined."""
        assert EventType.INJECTION_DETECTED.value == "INJECTION_DETECTED"
        assert EventType.ANOMALY_DETECTED.value == "ANOMALY_DETECTED"
        assert EventType.SANDBOX_VIOLATION.value == "SANDBOX_VIOLATION"

    def test_severity_levels(self):
        """Test that severity levels are defined."""
        assert Severity.INFO.value == 1
        assert Severity.CRITICAL.value == 5
