#!/usr/bin/env python3
"""
AR Security Suite - Sandbox Controller Hook

This script is invoked by PreToolUse hooks to enforce sandbox restrictions
based on the current skill's isolation level.

Exit codes:
  0 - Allow (access permitted)
  1 - Block (access denied)

Output:
  JSON object with sandbox decision to stderr
  User-facing message to stdout (if blocking)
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
from core.sandbox_runtime import SandboxRuntime, IsolationLevel
from core.audit_store import AuditStore, SecurityEvent


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description="AR Security Sandbox Controller")
    parser.add_argument("--hook", choices=["pre", "post"], required=True,
                       help="Hook type")
    parser.add_argument("--tool", required=True,
                       help="Tool being used")
    return parser.parse_args()


def get_tool_input() -> dict:
    """Get tool parameters from hook input."""
    try:
        input_data = json.loads(sys.stdin.read())
        return input_data.get("tool_input", {}) or input_data
    except (json.JSONDecodeError, IOError):
        return {}


def get_current_skill_level() -> IsolationLevel:
    """
    Get the isolation level for the current skill.

    In a real implementation, this would track which skill initiated
    the current action chain and look up its assessed level.
    """
    # Check environment variable for skill context
    skill_level = os.environ.get("AR_SKILL_LEVEL")
    if skill_level:
        try:
            return IsolationLevel(int(skill_level))
        except ValueError:
            pass

    # Default to monitored level if no skill context
    return IsolationLevel.MONITORED


def log_sandbox_event(
    action: str,
    allowed: bool,
    level: IsolationLevel,
    details: dict,
    config,
) -> None:
    """Log sandbox event to audit store."""
    if not config.audit.enabled:
        return

    try:
        store = AuditStore(
            db_path=str(config.get_audit_db_path()),
            retention_days=config.audit.retention_days,
        )

        event_type = "SANDBOX_CREATED" if allowed else "SANDBOX_VIOLATION"
        severity = 2 if allowed else 4  # INFO vs HIGH

        event = SecurityEvent(
            event_type=event_type,
            severity=severity,
            source="ar-sandbox",
            details={
                "action": action,
                "allowed": allowed,
                "isolation_level": level.value,
                "isolation_level_name": level.name,
                **details,
            },
            session_id=os.environ.get("CLAUDE_SESSION_ID"),
        )
        store.log_event(event)
    except Exception as e:
        print(f"[AR Security] Logging error: {e}", file=sys.stderr)


def check_file_operation(
    tool_input: dict,
    level: IsolationLevel,
    runtime: SandboxRuntime,
) -> tuple:
    """
    Check if a file operation is allowed.

    Returns: (allowed, reason)
    """
    file_path = tool_input.get("file_path") or tool_input.get("path", "")
    if not file_path:
        return True, "No file path specified"

    project_dir = os.environ.get("PROJECT_DIR", os.getcwd())
    return runtime.check_file_access(file_path, level, project_dir)


def check_bash_operation(
    tool_input: dict,
    level: IsolationLevel,
    runtime: SandboxRuntime,
) -> tuple:
    """
    Check if a bash operation is allowed.

    Returns: (allowed, reason)
    """
    command = tool_input.get("command", "")
    if not command:
        return True, "No command specified"

    # Air-gapped: no command execution
    if level == IsolationLevel.AIR_GAPPED:
        return False, "Command execution not allowed at air-gapped level"

    # Sandboxed: would run in container
    if level == IsolationLevel.SANDBOXED:
        # Check if Docker is available
        if not runtime.is_docker_available():
            return False, "Docker required for sandboxed execution but not available"
        return True, "Will execute in sandbox container"

    return True, "Allowed at trust level"


def main() -> int:
    """Main hook entry point."""
    try:
        args = parse_args()

        # Load configuration
        config = load_config()

        # Check if sandbox is enabled
        if not config.enabled or not config.sandbox.enabled:
            return 0

        # Only process pre-tool hooks
        if args.hook != "pre":
            return 0

        # Get current isolation level
        level = get_current_skill_level()

        # Full trust and monitored levels: allow everything
        if level <= IsolationLevel.MONITORED:
            return 0

        # Get tool parameters
        tool_input = get_tool_input()

        # Initialize sandbox runtime
        runtime = SandboxRuntime(
            container_image=config.sandbox.container_image,
            memory_limit=config.sandbox.container_memory_limit,
            cpu_limit=config.sandbox.container_cpu_limit,
            network_mode=config.sandbox.container_network,
            timeout=config.sandbox.container_timeout,
        )

        # Check based on tool type
        allowed = True
        reason = "Allowed"

        if args.tool in ("Read", "Write", "Edit"):
            allowed, reason = check_file_operation(tool_input, level, runtime)

        elif args.tool == "Bash":
            allowed, reason = check_bash_operation(tool_input, level, runtime)

        elif args.tool == "WebFetch":
            url = tool_input.get("url", "")
            # Extract host from URL
            from urllib.parse import urlparse
            try:
                host = urlparse(url).netloc
            except Exception:
                host = url
            allowed, reason = runtime.check_network_access(host, level)

        # Log the decision
        log_sandbox_event(
            action=args.tool,
            allowed=allowed,
            level=level,
            details={
                "reason": reason,
                "tool_input_keys": list(tool_input.keys()),
            },
            config=config,
        )

        # Output decision
        decision = {
            "allowed": allowed,
            "reason": reason,
            "isolation_level": level.name,
        }
        print(json.dumps(decision), file=sys.stderr)

        if not allowed:
            level_desc = runtime.get_level_description(level)
            print(f"[AR Security] Sandbox violation at {level_desc['name']} level")
            print(f"  Reason: {reason}")
            return 1

        return 0

    except Exception as e:
        # On error, allow action through but log error
        print(f"[AR Security] Sandbox error: {e}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
