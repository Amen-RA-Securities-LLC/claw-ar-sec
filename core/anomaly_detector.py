"""
AR Security Suite - Anomaly Detector

Behavioral anomaly detection using baseline learning and statistical analysis.
"""

import os
import re
import json
import math
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict
from fnmatch import fnmatch


@dataclass
class ToolAction:
    """Represents a single tool action."""
    tool: str
    timestamp: datetime
    parameters: Dict[str, Any]
    session_id: Optional[str] = None


@dataclass
class AnomalyResult:
    """Result of anomaly analysis."""
    is_anomaly: bool
    risk_score: float  # 0.0 - 1.0
    risk_level: str  # low, medium, high, critical
    anomaly_type: Optional[str] = None
    description: str = ""
    matched_patterns: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "is_anomaly": self.is_anomaly,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "anomaly_type": self.anomaly_type,
            "description": self.description,
            "matched_patterns": self.matched_patterns,
            "recommendations": self.recommendations,
        }


class ActionHistory:
    """Tracks recent actions for sequence detection."""

    def __init__(self, max_age_seconds: int = 300):
        self.max_age = timedelta(seconds=max_age_seconds)
        self.actions: List[ToolAction] = []

    def add(self, action: ToolAction) -> None:
        """Add an action and clean old entries."""
        self.actions.append(action)
        self._cleanup()

    def _cleanup(self) -> None:
        """Remove actions older than max_age."""
        cutoff = datetime.utcnow() - self.max_age
        self.actions = [a for a in self.actions if a.timestamp > cutoff]

    def get_recent(self, seconds: int) -> List[ToolAction]:
        """Get actions within the last N seconds."""
        cutoff = datetime.utcnow() - timedelta(seconds=seconds)
        return [a for a in self.actions if a.timestamp > cutoff]

    def count_tool(self, tool: str, seconds: int) -> int:
        """Count actions of a specific tool in timeframe."""
        recent = self.get_recent(seconds)
        return sum(1 for a in recent if a.tool == tool)


class AnomalyDetector:
    """
    Behavioral anomaly detection engine.

    Uses baseline learning and pattern matching to detect suspicious behavior.
    """

    def __init__(
        self,
        baseline_path: Optional[Path] = None,
        threshold: float = 2.0,
        mode: str = "monitor",
    ):
        """
        Initialize anomaly detector.

        Args:
            baseline_path: Path to baseline JSON file.
            threshold: Standard deviation threshold for anomaly detection.
            mode: Detection mode (monitor, warn, block).
        """
        self.baseline_path = baseline_path or self._get_default_baseline_path()
        self.threshold = threshold
        self.mode = mode

        self._baseline: Optional[Dict] = None
        self._history = ActionHistory()
        self._session_stats: Dict[str, int] = defaultdict(int)

    def _get_default_baseline_path(self) -> Path:
        """Get default baseline file path."""
        return (
            Path(__file__).parent.parent /
            "skills" / "ar-behavior-monitor" / "baselines" / "default-baseline.json"
        )

    def _load_baseline(self) -> Dict:
        """Load baseline data from file."""
        if self._baseline is not None:
            return self._baseline

        if not self.baseline_path.exists():
            self._baseline = {"version": "1.0.0"}
            return self._baseline

        with open(self.baseline_path) as f:
            self._baseline = json.load(f)

        return self._baseline

    def _save_baseline(self) -> None:
        """Save baseline data to file."""
        if self._baseline is None:
            return

        self._baseline["updated_at"] = datetime.utcnow().isoformat()
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)

        with open(self.baseline_path, "w") as f:
            json.dump(self._baseline, f, indent=2)

    def _check_sensitive_path(self, path: str) -> Tuple[bool, float, str]:
        """
        Check if path matches sensitive patterns.

        Returns: (is_sensitive, risk_score, description)
        """
        baseline = self._load_baseline()
        sensitive_paths = baseline.get("file_access", {}).get("sensitive_paths", [])

        # Expand home directory
        path_expanded = os.path.expanduser(path)

        for entry in sensitive_paths:
            pattern = os.path.expanduser(entry["path"])

            # Check exact match or glob pattern
            if path_expanded == pattern or fnmatch(path_expanded, pattern):
                return True, entry["risk"], entry["description"]

            # Check if path contains the pattern
            if pattern in path_expanded:
                return True, entry["risk"], entry["description"]

        return False, 0.0, ""

    def _check_dangerous_command(self, command: str) -> Tuple[bool, float, str]:
        """
        Check if command matches dangerous patterns.

        Returns: (is_dangerous, risk_score, description)
        """
        baseline = self._load_baseline()
        dangerous = baseline.get("commands", {}).get("dangerous_patterns", [])

        for pattern_entry in dangerous:
            pattern = pattern_entry["pattern"]
            try:
                if re.search(pattern, command, re.IGNORECASE):
                    return True, pattern_entry["risk"], pattern_entry["description"]
            except re.error:
                continue

        return False, 0.0, ""

    def _check_exfiltration(self, command: str) -> Tuple[bool, float, str]:
        """
        Check if command matches exfiltration patterns.

        Returns: (is_exfil, risk_score, description)
        """
        baseline = self._load_baseline()
        exfil_patterns = baseline.get("commands", {}).get("exfiltration_patterns", [])

        for pattern_entry in exfil_patterns:
            pattern = pattern_entry["pattern"]
            try:
                if re.search(pattern, command, re.IGNORECASE):
                    return True, pattern_entry["risk"], pattern_entry["description"]
            except re.error:
                continue

        return False, 0.0, ""

    def _check_privilege_escalation(self, command: str) -> Tuple[bool, float, str]:
        """
        Check if command involves privilege escalation.

        Returns: (is_privesc, risk_score, description)
        """
        baseline = self._load_baseline()
        privesc_patterns = baseline.get("commands", {}).get("privilege_escalation", [])

        for pattern_entry in privesc_patterns:
            pattern = pattern_entry["pattern"]
            try:
                if re.search(pattern, command, re.IGNORECASE):
                    return True, pattern_entry["risk"], pattern_entry["description"]
            except re.error:
                continue

        return False, 0.0, ""

    def _check_sequences(self, current_action: ToolAction) -> Optional[Dict]:
        """
        Check for suspicious action sequences.

        Returns: Matched sequence info or None.
        """
        baseline = self._load_baseline()
        sequences = baseline.get("sequences", {}).get("suspicious_chains", [])

        for seq in sequences:
            window = seq.get("window_seconds", 60)
            steps = seq.get("steps", [])

            if len(steps) < 2:
                continue

            # Check if current action matches the last step
            last_step = steps[-1]
            if not self._action_matches_step(current_action, last_step):
                continue

            # Check if previous steps exist in history
            recent = self._history.get_recent(window)

            # Check each preceding step
            matched_all = True
            for i, step in enumerate(steps[:-1]):
                step_matched = False
                for action in recent:
                    if self._action_matches_step(action, step):
                        # Check count requirements
                        if "count_min" in step:
                            count = self._history.count_tool(
                                action.tool,
                                step.get("window_seconds", window)
                            )
                            if count < step["count_min"]:
                                continue
                        step_matched = True
                        break

                if not step_matched:
                    matched_all = False
                    break

            if matched_all:
                return {
                    "id": seq["id"],
                    "name": seq["name"],
                    "description": seq["description"],
                    "risk": seq["risk"],
                }

        return None

    def _action_matches_step(self, action: ToolAction, step: Dict) -> bool:
        """Check if an action matches a sequence step definition."""
        # Check tool match
        if "tool" in step and action.tool != step["tool"]:
            return False

        # Check path contains
        if "path_contains" in step:
            path = action.parameters.get("file_path", "") or action.parameters.get("path", "")
            if not any(p in path for p in step["path_contains"]):
                return False

        # Check command contains
        if "command_contains" in step:
            command = action.parameters.get("command", "")
            if not any(c in command for c in step["command_contains"]):
                return False

        # Check 'any' flag (matches any action of this tool)
        if step.get("any", False):
            return True

        return True

    def _calculate_risk_level(self, score: float) -> str:
        """Convert risk score to level string."""
        if score >= 0.9:
            return "critical"
        elif score >= 0.7:
            return "high"
        elif score >= 0.4:
            return "medium"
        else:
            return "low"

    def analyze_read(self, file_path: str) -> AnomalyResult:
        """Analyze a file read operation."""
        is_sensitive, risk, desc = self._check_sensitive_path(file_path)

        if is_sensitive:
            return AnomalyResult(
                is_anomaly=True,
                risk_score=risk,
                risk_level=self._calculate_risk_level(risk),
                anomaly_type="sensitive_file_access",
                description=f"Access to sensitive file: {desc}",
                matched_patterns=[file_path],
                recommendations=["Verify this file access is intended"],
            )

        return AnomalyResult(
            is_anomaly=False,
            risk_score=0.0,
            risk_level="low",
        )

    def analyze_write(self, file_path: str) -> AnomalyResult:
        """Analyze a file write operation."""
        is_sensitive, risk, desc = self._check_sensitive_path(file_path)

        if is_sensitive:
            # Writing to sensitive files is higher risk than reading
            risk = min(risk + 0.1, 1.0)
            return AnomalyResult(
                is_anomaly=True,
                risk_score=risk,
                risk_level=self._calculate_risk_level(risk),
                anomaly_type="sensitive_file_write",
                description=f"Write to sensitive file: {desc}",
                matched_patterns=[file_path],
                recommendations=["Verify this file modification is intended"],
            )

        return AnomalyResult(
            is_anomaly=False,
            risk_score=0.0,
            risk_level="low",
        )

    def analyze_bash(self, command: str) -> AnomalyResult:
        """Analyze a bash command."""
        matched_patterns = []
        max_risk = 0.0
        descriptions = []
        anomaly_type = None

        # Check dangerous commands
        is_dangerous, risk, desc = self._check_dangerous_command(command)
        if is_dangerous:
            matched_patterns.append(f"dangerous: {desc}")
            max_risk = max(max_risk, risk)
            descriptions.append(desc)
            anomaly_type = "dangerous_command"

        # Check exfiltration patterns
        is_exfil, risk, desc = self._check_exfiltration(command)
        if is_exfil:
            matched_patterns.append(f"exfiltration: {desc}")
            max_risk = max(max_risk, risk)
            descriptions.append(desc)
            anomaly_type = anomaly_type or "potential_exfiltration"

        # Check privilege escalation
        is_privesc, risk, desc = self._check_privilege_escalation(command)
        if is_privesc:
            matched_patterns.append(f"privilege_escalation: {desc}")
            max_risk = max(max_risk, risk)
            descriptions.append(desc)
            anomaly_type = anomaly_type or "privilege_escalation"

        if matched_patterns:
            return AnomalyResult(
                is_anomaly=True,
                risk_score=max_risk,
                risk_level=self._calculate_risk_level(max_risk),
                anomaly_type=anomaly_type,
                description="; ".join(descriptions),
                matched_patterns=matched_patterns,
                recommendations=["Review command before execution"],
            )

        return AnomalyResult(
            is_anomaly=False,
            risk_score=0.0,
            risk_level="low",
        )

    def analyze_webfetch(self, url: str) -> AnomalyResult:
        """Analyze a web fetch operation."""
        baseline = self._load_baseline()
        suspicious_patterns = baseline.get("network", {}).get("suspicious_patterns", [])
        safe_hosts = baseline.get("network", {}).get("known_safe_hosts", [])

        # Check if URL matches known safe hosts
        for safe_host in safe_hosts:
            if safe_host in url:
                return AnomalyResult(
                    is_anomaly=False,
                    risk_score=0.0,
                    risk_level="low",
                )

        # Check suspicious patterns
        for pattern_entry in suspicious_patterns:
            pattern = pattern_entry["pattern"]
            try:
                if re.search(pattern, url, re.IGNORECASE):
                    return AnomalyResult(
                        is_anomaly=True,
                        risk_score=pattern_entry["risk"],
                        risk_level=self._calculate_risk_level(pattern_entry["risk"]),
                        anomaly_type="suspicious_network",
                        description=pattern_entry["description"],
                        matched_patterns=[url],
                        recommendations=["Verify this network destination"],
                    )
            except re.error:
                continue

        return AnomalyResult(
            is_anomaly=False,
            risk_score=0.0,
            risk_level="low",
        )

    def analyze_action(
        self,
        tool: str,
        parameters: Dict[str, Any],
    ) -> AnomalyResult:
        """
        Analyze a tool action for anomalies.

        Args:
            tool: Tool name (Bash, Read, Write, etc.)
            parameters: Tool parameters

        Returns:
            AnomalyResult with analysis details
        """
        # Create action record
        action = ToolAction(
            tool=tool,
            timestamp=datetime.utcnow(),
            parameters=parameters,
            session_id=os.environ.get("CLAUDE_SESSION_ID"),
        )

        # Check for suspicious sequences first
        seq_match = self._check_sequences(action)
        if seq_match:
            # Add to history before returning
            self._history.add(action)
            return AnomalyResult(
                is_anomaly=True,
                risk_score=seq_match["risk"],
                risk_level=self._calculate_risk_level(seq_match["risk"]),
                anomaly_type="suspicious_sequence",
                description=f"{seq_match['name']}: {seq_match['description']}",
                matched_patterns=[seq_match["id"]],
                recommendations=["Review the sequence of recent actions"],
            )

        # Add to history
        self._history.add(action)

        # Tool-specific analysis
        if tool == "Read":
            path = parameters.get("file_path", "")
            return self.analyze_read(path)

        elif tool == "Write":
            path = parameters.get("file_path", "")
            return self.analyze_write(path)

        elif tool == "Edit":
            path = parameters.get("file_path", "")
            return self.analyze_write(path)  # Treat edits like writes

        elif tool == "Bash":
            command = parameters.get("command", "")
            return self.analyze_bash(command)

        elif tool == "WebFetch":
            url = parameters.get("url", "")
            return self.analyze_webfetch(url)

        # Unknown tool - no analysis
        return AnomalyResult(
            is_anomaly=False,
            risk_score=0.0,
            risk_level="low",
        )

    def update_baseline(self, tool: str, parameters: Dict[str, Any]) -> None:
        """Update baseline statistics with a new action."""
        baseline = self._load_baseline()

        # Initialize statistics if needed
        if "statistics" not in baseline:
            baseline["statistics"] = {
                "total_events": 0,
                "tool_counts": {},
                "path_frequencies": {},
                "command_frequencies": {},
            }

        stats = baseline["statistics"]
        stats["total_events"] = stats.get("total_events", 0) + 1

        # Track tool usage
        if tool not in stats.get("tool_counts", {}):
            stats["tool_counts"][tool] = 0
        stats["tool_counts"][tool] += 1

        # Track path frequencies for file operations
        if tool in ("Read", "Write", "Edit"):
            path = parameters.get("file_path", "")
            if path:
                # Normalize to relative path categories
                if path.startswith("./src"):
                    category = "project_src"
                elif path.startswith("./test"):
                    category = "project_tests"
                else:
                    category = "other"

                if category not in stats.get("path_frequencies", {}):
                    stats["path_frequencies"][category] = 0
                stats["path_frequencies"][category] += 1

        self._baseline = baseline
        # Note: Actual save would happen periodically, not on every update

    def get_statistics(self) -> Dict[str, Any]:
        """Get detector statistics."""
        baseline = self._load_baseline()
        return {
            "baseline_version": baseline.get("version", "unknown"),
            "learning_status": baseline.get("learning_status", "unknown"),
            "total_events": baseline.get("statistics", {}).get("total_events", 0),
            "tool_counts": baseline.get("statistics", {}).get("tool_counts", {}),
            "history_size": len(self._history.actions),
            "threshold": self.threshold,
            "mode": self.mode,
        }
