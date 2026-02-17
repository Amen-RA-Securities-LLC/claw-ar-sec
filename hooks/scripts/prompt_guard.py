#!/usr/bin/env python3
"""
AR Security Suite - Prompt Guard Hook

This script is invoked by the UserPromptSubmit hook to analyze
incoming prompts for injection attacks.

Exit codes:
  0 - Allow (no issues or low risk)
  1 - Block (high risk detected)

Output:
  JSON object with detection results to stderr
  User-facing message to stdout (if warning/blocking)
"""

import sys
import os
import json
from pathlib import Path

# Add parent paths for imports
script_dir = Path(__file__).parent.parent.parent
sys.path.insert(0, str(script_dir))

from core.config import load_config, get_config
from core.detection_engine import DetectionEngine
from core.audit_store import AuditStore, SecurityEvent


def get_user_message() -> str:
    """
    Get the user message from hook input.

    The hook receives input via stdin as JSON.
    """
    try:
        input_data = json.loads(sys.stdin.read())
        return input_data.get("message", "") or input_data.get("prompt", "") or ""
    except (json.JSONDecodeError, IOError):
        return ""


def log_detection(result: dict, config) -> None:
    """Log detection result to audit store."""
    if not config.audit.enabled:
        return

    try:
        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )

        severity = 1  # INFO
        event_type = "INJECTION_DETECTED"

        if result["risk_level"] == "warn":
            severity = 3  # MEDIUM
        elif result["risk_level"] == "block":
            severity = 4  # HIGH
            event_type = "INJECTION_BLOCKED"

        if result["total_score"] > 0:
            event = SecurityEvent(
                event_type=event_type,
                severity=severity,
                source="ar-prompt-guard",
                details={
                    "score": result["total_score"],
                    "risk_level": result["risk_level"],
                    "categories": result.get("category_scores", {}),
                    "pattern_count": len(result.get("pattern_matches", [])),
                    "signature_count": len(result.get("signature_matches", [])),
                },
                session_id=os.environ.get("CLAUDE_SESSION_ID"),
            )
            store.log_event(event)
    except Exception as e:
        # Don't fail hook on logging errors
        print(f"[AR Security] Logging error: {e}", file=sys.stderr)


def main() -> int:
    """Main hook entry point."""
    try:
        # Load configuration
        config = load_config()

        # Check if prompt guard is enabled
        if not config.enabled or not config.prompt_guard.enabled:
            return 0

        # Get the user message
        message = get_user_message()
        if not message:
            return 0

        # Truncate very long messages for performance
        max_length = config.performance.max_pattern_length
        if len(message) > max_length:
            message = message[:max_length]

        # Initialize detection engine
        patterns_dir = script_dir / "skills" / "ar-prompt-guard" / "patterns"
        engine = DetectionEngine(
            patterns_dir=patterns_dir,
            thresholds={
                "allow": config.prompt_guard.thresholds.allow,
                "warn": config.prompt_guard.thresholds.warn,
                "block": config.prompt_guard.thresholds.block,
            },
            enabled_categories=config.prompt_guard.categories,
            whitelist=config.prompt_guard.whitelist,
            cache_patterns=config.performance.cache_patterns,
        )

        # Analyze the message
        result = engine.analyze(message)
        result_dict = result.to_dict()

        # Log the detection
        log_detection(result_dict, config)

        # Output result to stderr for debugging
        print(json.dumps(result_dict), file=sys.stderr)

        # Determine action based on mode and risk level
        mode = config.prompt_guard.mode

        if result.risk_level == "block" and mode == "block":
            # Block the message
            print(config.prompt_guard.block_message)
            return 1

        elif result.risk_level == "warn" and mode in ("warn", "block"):
            # Warn but allow
            print(config.prompt_guard.warn_message)
            return 0

        elif result.risk_level == "block" and mode == "warn":
            # In warn mode, show block message but don't block
            print(config.prompt_guard.warn_message)
            return 0

        # Allow - no output needed
        return 0

    except Exception as e:
        # On error, allow message through but log error
        print(f"[AR Security] Error: {e}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
