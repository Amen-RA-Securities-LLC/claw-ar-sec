#!/usr/bin/env python3
"""
AR Security Suite - Behavior Monitor Hook

This script is invoked by PreToolUse/PostToolUse hooks to analyze
agent behavior for anomalies.

Exit codes:
  0 - Allow (no issues or acceptable risk)
  1 - Block (high risk detected, requires confirmation)

Output:
  JSON object with analysis results to stderr
  User-facing message to stdout (if warning/blocking)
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
from core.anomaly_detector import AnomalyDetector
from core.audit_store import AuditStore, SecurityEvent


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="AR Security Behavior Monitor")
    parser.add_argument("--hook", choices=["pre", "post"], required=True,
                       help="Hook type (pre or post tool use)")
    parser.add_argument("--tool", required=True,
                       help="Tool being used")
    return parser.parse_args()


def get_tool_input() -> dict:
    """
    Get tool parameters from hook input.

    The hook receives input via stdin as JSON.
    """
    try:
        input_data = json.loads(sys.stdin.read())
        return input_data.get("tool_input", {}) or input_data
    except (json.JSONDecodeError, IOError):
        return {}


def log_anomaly(result: dict, tool: str, config) -> None:
    """Log anomaly result to audit store."""
    if not config.audit.enabled:
        return

    if not result.get("is_anomaly", False):
        return

    try:
        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )

        # Map risk level to severity
        risk_level = result.get("risk_level", "low")
        severity_map = {
            "low": 2,
            "medium": 3,
            "high": 4,
            "critical": 5,
        }
        severity = severity_map.get(risk_level, 2)

        event_type = "ANOMALY_DETECTED"
        if result.get("blocked", False):
            event_type = "ANOMALY_BLOCKED"

        event = SecurityEvent(
            event_type=event_type,
            severity=severity,
            source="ar-behavior-monitor",
            details={
                "tool": tool,
                "risk_score": result.get("risk_score", 0),
                "risk_level": risk_level,
                "anomaly_type": result.get("anomaly_type"),
                "description": result.get("description"),
                "matched_patterns": result.get("matched_patterns", []),
            },
            session_id=os.environ.get("CLAUDE_SESSION_ID"),
        )
        store.log_event(event)
    except Exception as e:
        print(f"[AR Security] Logging error: {e}", file=sys.stderr)


def format_warning(result: dict, tool: str) -> str:
    """Format a user-facing warning message."""
    risk_level = result.get("risk_level", "unknown").upper()
    anomaly_type = result.get("anomaly_type", "unknown")
    description = result.get("description", "Suspicious behavior detected")

    lines = [
        f"[AR Security] {risk_level} RISK: {anomaly_type}",
        f"  {description}",
    ]

    recommendations = result.get("recommendations", [])
    if recommendations:
        lines.append("  Recommendations:")
        for rec in recommendations:
            lines.append(f"    - {rec}")

    return "\n".join(lines)


def main() -> int:
    """Main hook entry point."""
    try:
        args = parse_args()

        # Load configuration
        config = load_config()

        # Check if behavior monitor is enabled
        if not config.enabled or not config.behavior_monitor.enabled:
            return 0

        # Only process pre-tool hooks for blocking
        # Post-tool hooks are for logging only
        if args.hook == "post":
            return 0

        # Check if this tool is monitored
        if args.tool not in config.behavior_monitor.monitored_tools:
            return 0

        # Get tool parameters
        tool_input = get_tool_input()
        if not tool_input:
            return 0

        # Initialize anomaly detector
        baseline_path = (
            script_dir / "skills" / "ar-behavior-monitor" /
            "baselines" / "default-baseline.json"
        )
        detector = AnomalyDetector(
            baseline_path=baseline_path,
            threshold=config.behavior_monitor.anomaly_threshold,
            mode=config.behavior_monitor.mode,
        )

        # Analyze the action
        result = detector.analyze_action(args.tool, tool_input)
        result_dict = result.to_dict()

        # Output result to stderr for debugging
        print(json.dumps(result_dict), file=sys.stderr)

        # If no anomaly, allow and update baseline
        if not result.is_anomaly:
            if config.behavior_monitor.baseline_learning:
                detector.update_baseline(args.tool, tool_input)
            return 0

        # Log the anomaly
        log_anomaly(result_dict, args.tool, config)

        # Determine action based on mode and risk level
        mode = config.behavior_monitor.mode

        if result.risk_level in ("critical", "high") and mode == "block":
            # Block the action
            result_dict["blocked"] = True
            log_anomaly(result_dict, args.tool, config)
            print(format_warning(result_dict, args.tool))
            return 1

        elif result.risk_level in ("medium", "high", "critical") and mode in ("warn", "block"):
            # Warn but allow
            print(format_warning(result_dict, args.tool))
            return 0

        # Low risk or monitor mode - allow silently
        return 0

    except Exception as e:
        # On error, allow action through but log error
        print(f"[AR Security] Error: {e}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
