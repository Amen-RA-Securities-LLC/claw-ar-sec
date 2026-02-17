#!/usr/bin/env python3
"""
AR Security Suite - Audit Logger Hook

This script is invoked by PostToolUse and session hooks to log
events to the audit store.

Exit codes:
  0 - Always (logging should never block execution)

Output:
  JSON object with logging status to stderr
"""

import sys
import os
import json
import argparse
from pathlib import Path
from datetime import datetime

# Add parent paths for imports
script_dir = Path(__file__).parent.parent.parent
sys.path.insert(0, str(script_dir))

from core.config import load_config
from core.audit_store import AuditStore, SecurityEvent


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="AR Security Audit Logger")
    parser.add_argument("--hook", choices=["pre", "post"], required=False,
                       help="Hook type")
    parser.add_argument("--event", required=False,
                       help="Event type to log (for direct event logging)")
    parser.add_argument("--tool", required=False,
                       help="Tool name (for tool use logging)")
    return parser.parse_args()


def get_hook_input() -> dict:
    """Get input from hook via stdin."""
    try:
        return json.loads(sys.stdin.read())
    except (json.JSONDecodeError, IOError):
        return {}


def log_session_event(event_type: str, config) -> None:
    """Log session start/end events."""
    if event_type not in config.audit.events:
        return

    try:
        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )

        event = SecurityEvent(
            event_type=event_type,
            severity=1,  # INFO
            source="ar-audit",
            details={
                "working_directory": os.getcwd(),
                "user": os.environ.get("USER", "unknown"),
            },
            session_id=os.environ.get("CLAUDE_SESSION_ID"),
        )
        store.log_event(event)

        print(json.dumps({"logged": True, "event_type": event_type}), file=sys.stderr)

    except Exception as e:
        print(json.dumps({"logged": False, "error": str(e)}), file=sys.stderr)


def log_tool_use(hook_input: dict, config) -> None:
    """Log tool usage for general audit trail."""
    # Skip if we're in minimal logging mode
    if not config.audit.include_content:
        # Only log tool usage if it's part of the event list
        # For now, we skip general tool logging to avoid noise
        return

    try:
        tool_name = hook_input.get("tool", "unknown")
        tool_input = hook_input.get("tool_input", {})
        tool_result = hook_input.get("tool_result", {})

        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )

        # Create summary without sensitive content
        details = {
            "tool": tool_name,
            "input_keys": list(tool_input.keys()) if isinstance(tool_input, dict) else [],
            "success": tool_result.get("success", True) if isinstance(tool_result, dict) else True,
        }

        event = SecurityEvent(
            event_type="TOOL_USE",
            severity=1,  # INFO
            source="ar-audit",
            details=details,
            session_id=os.environ.get("CLAUDE_SESSION_ID"),
        )
        store.log_event(event)

    except Exception as e:
        print(json.dumps({"logged": False, "error": str(e)}), file=sys.stderr)


def cleanup_old_events(config) -> None:
    """Cleanup events older than retention period."""
    try:
        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )
        removed = store.cleanup_old_events()
        if removed > 0:
            print(json.dumps({"cleanup": True, "removed": removed}), file=sys.stderr)
    except Exception:
        pass


def main() -> int:
    """Main hook entry point."""
    try:
        args = parse_args()

        # Load configuration
        config = load_config()

        # Check if audit is enabled
        if not config.enabled or not config.audit.enabled:
            return 0

        # Direct event logging (session start/end)
        if args.event:
            log_session_event(args.event, config)
            # Cleanup on session start
            if args.event == "SESSION_START":
                cleanup_old_events(config)
            return 0

        # Post-tool use logging
        if args.hook == "post":
            hook_input = get_hook_input()
            if hook_input:
                log_tool_use(hook_input, config)
            return 0

        return 0

    except Exception as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
