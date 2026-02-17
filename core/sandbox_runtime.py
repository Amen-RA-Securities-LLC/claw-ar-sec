"""
AR Security Suite - Sandbox Runtime

Skill isolation and trust assessment runtime.
"""

import os
import re
import json
import hashlib
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import IntEnum


class IsolationLevel(IntEnum):
    """Skill isolation levels."""
    FULL_TRUST = 0    # Unrestricted access
    MONITORED = 1     # Full access with logging
    RESTRICTED = 2    # Project-only file access
    SANDBOXED = 3     # Docker container
    AIR_GAPPED = 4    # Isolated container, no network


@dataclass
class TrustAssessment:
    """Result of trust assessment for a skill."""
    skill_name: str
    signature_score: int  # 0-30
    reputation_score: int  # 0-30
    analysis_score: int  # 0-40
    total_score: int  # 0-100
    recommended_level: IsolationLevel
    details: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "skill_name": self.skill_name,
            "signature_score": self.signature_score,
            "reputation_score": self.reputation_score,
            "analysis_score": self.analysis_score,
            "total_score": self.total_score,
            "recommended_level": self.recommended_level.value,
            "recommended_level_name": self.recommended_level.name,
            "details": self.details,
            "warnings": self.warnings,
        }


@dataclass
class SandboxResult:
    """Result of running a command in sandbox."""
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    execution_time_ms: float
    resource_usage: Dict[str, Any] = field(default_factory=dict)


class TrustAssessor:
    """Assesses trust level for skills."""

    # Suspicious patterns for static analysis
    SUSPICIOUS_PATTERNS = [
        (r"subprocess|os\.system|os\.popen", "shell_execution", 10),
        (r"eval\s*\(|exec\s*\(", "dynamic_execution", 15),
        (r"requests\.|urllib|httpx|aiohttp", "network_access", 5),
        (r"open\s*\([^)]*['\"]w['\"]", "file_write", 5),
        (r"(password|secret|api[_-]?key|token)\s*=", "credential_pattern", 10),
        (r"base64\.(b64)?decode", "base64_decode", 5),
        (r"\\x[0-9a-f]{2}", "hex_encoding", 8),
        (r"import\s+ctypes|from\s+ctypes", "native_code", 15),
        (r"socket\.", "raw_socket", 10),
        (r"pickle\.load|dill\.load", "deserialization", 12),
    ]

    # Known malicious patterns
    MALICIOUS_PATTERNS = [
        (r"rm\s+-rf\s+/", "destructive_command"),
        (r"curl.*\|\s*sh", "remote_execution"),
        (r"nc\s+-e", "reverse_shell"),
        (r"fork\s*bomb|:\(\)\s*\{\s*:\|:&\s*\}", "fork_bomb"),
    ]

    def __init__(
        self,
        trusted_sources: Optional[List[str]] = None,
        trust_weights: Optional[Dict[str, float]] = None,
    ):
        """
        Initialize trust assessor.

        Args:
            trusted_sources: List of trusted skill sources.
            trust_weights: Weight for each trust factor.
        """
        self.trusted_sources = trusted_sources or ["anthropic", "ar-security"]
        self.trust_weights = trust_weights or {
            "signature": 0.30,
            "reputation": 0.30,
            "static_analysis": 0.40,
        }

    def _verify_signature(self, skill_path: Path) -> Tuple[int, Dict]:
        """
        Verify skill signature.

        Returns: (score, details)
        """
        sig_file = skill_path / "SIGNATURE"
        if not sig_file.exists():
            return 0, {"status": "unsigned", "message": "No signature found"}

        # In production, this would verify against known public keys
        # For now, check if signature file exists and has content
        try:
            with open(sig_file) as f:
                sig_content = f.read().strip()

            if not sig_content:
                return 0, {"status": "empty", "message": "Empty signature file"}

            # Check for trusted signers (placeholder)
            if "anthropic" in sig_content.lower():
                return 30, {"status": "verified", "signer": "anthropic"}
            elif "ar-security" in sig_content.lower():
                return 25, {"status": "verified", "signer": "ar-security"}
            else:
                return 15, {"status": "unknown_signer", "message": "Unknown signing key"}

        except Exception as e:
            return 0, {"status": "error", "message": str(e)}

    def _check_reputation(self, skill_name: str, skill_path: Path) -> Tuple[int, Dict]:
        """
        Check skill source reputation.

        Returns: (score, details)
        """
        # Check plugin.json for source info
        plugin_json = skill_path / ".claude-plugin" / "plugin.json"
        if plugin_json.exists():
            try:
                with open(plugin_json) as f:
                    plugin_data = json.load(f)

                author = plugin_data.get("author", "").lower()

                if author in [s.lower() for s in self.trusted_sources]:
                    return 30, {"source": author, "trusted": True}

                # Check for registry info
                homepage = plugin_data.get("homepage", "")
                if "github.com/anthropics" in homepage:
                    return 25, {"source": "anthropic-github", "trusted": True}

            except (json.JSONDecodeError, IOError):
                pass

        # Check for SKILL.md metadata
        skill_md = skill_path / "SKILL.md"
        if skill_md.exists():
            try:
                with open(skill_md) as f:
                    content = f.read()

                # Look for trusted source mentions
                for source in self.trusted_sources:
                    if source.lower() in content.lower():
                        return 20, {"source": source, "in_metadata": True}

            except IOError:
                pass

        return 0, {"source": "unknown", "trusted": False}

    def _static_analysis(self, skill_path: Path) -> Tuple[int, Dict, List[str]]:
        """
        Perform static analysis on skill code.

        Returns: (score, details, warnings)
        """
        score = 40  # Start with full score
        findings = []
        warnings = []

        # Scan Python files
        for py_file in skill_path.rglob("*.py"):
            try:
                with open(py_file) as f:
                    content = f.read()

                # Check for malicious patterns first
                for pattern, name in self.MALICIOUS_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        score = -20  # Negative score for malicious
                        findings.append({
                            "file": str(py_file.relative_to(skill_path)),
                            "pattern": name,
                            "severity": "critical",
                        })
                        warnings.append(f"CRITICAL: {name} pattern in {py_file.name}")

                # Check for suspicious patterns
                for pattern, name, penalty in self.SUSPICIOUS_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        score -= penalty
                        findings.append({
                            "file": str(py_file.relative_to(skill_path)),
                            "pattern": name,
                            "penalty": penalty,
                        })
                        warnings.append(f"Warning: {name} pattern in {py_file.name}")

            except (IOError, UnicodeDecodeError):
                continue

        # Scan shell scripts
        for sh_file in skill_path.rglob("*.sh"):
            try:
                with open(sh_file) as f:
                    content = f.read()

                for pattern, name in self.MALICIOUS_PATTERNS:
                    if re.search(pattern, content, re.IGNORECASE):
                        score = -20
                        findings.append({
                            "file": str(sh_file.relative_to(skill_path)),
                            "pattern": name,
                            "severity": "critical",
                        })
                        warnings.append(f"CRITICAL: {name} in {sh_file.name}")

            except (IOError, UnicodeDecodeError):
                continue

        # Ensure score is within bounds
        score = max(min(score, 40), -20)

        details = {
            "files_scanned": len(list(skill_path.rglob("*.py"))) + len(list(skill_path.rglob("*.sh"))),
            "findings_count": len(findings),
            "findings": findings[:10],  # Limit findings in output
        }

        return score, details, warnings

    def _determine_level(self, total_score: int) -> IsolationLevel:
        """Determine recommended isolation level from score."""
        if total_score >= 85:
            return IsolationLevel.FULL_TRUST
        elif total_score >= 60:
            return IsolationLevel.MONITORED
        elif total_score >= 35:
            return IsolationLevel.RESTRICTED
        elif total_score >= 10:
            return IsolationLevel.SANDBOXED
        else:
            return IsolationLevel.AIR_GAPPED

    def assess(self, skill_path: Path) -> TrustAssessment:
        """
        Perform full trust assessment on a skill.

        Args:
            skill_path: Path to skill directory.

        Returns:
            TrustAssessment with scores and recommendations.
        """
        skill_name = skill_path.name

        # Run assessments
        sig_score, sig_details = self._verify_signature(skill_path)
        rep_score, rep_details = self._check_reputation(skill_name, skill_path)
        analysis_score, analysis_details, warnings = self._static_analysis(skill_path)

        # Calculate weighted total
        total_score = int(
            sig_score * self.trust_weights["signature"] / 0.30 +
            rep_score * self.trust_weights["reputation"] / 0.30 +
            analysis_score * self.trust_weights["static_analysis"] / 0.40
        )
        total_score = max(min(total_score, 100), 0)

        # Determine isolation level
        recommended_level = self._determine_level(total_score)

        return TrustAssessment(
            skill_name=skill_name,
            signature_score=sig_score,
            reputation_score=rep_score,
            analysis_score=analysis_score,
            total_score=total_score,
            recommended_level=recommended_level,
            details={
                "signature": sig_details,
                "reputation": rep_details,
                "analysis": analysis_details,
            },
            warnings=warnings,
        )


class SandboxRuntime:
    """
    Runtime for sandboxed skill execution.
    """

    def __init__(
        self,
        container_image: str = "ar-security/sandbox:latest",
        memory_limit: str = "512m",
        cpu_limit: str = "0.5",
        network_mode: str = "none",
        timeout: int = 300,
    ):
        """
        Initialize sandbox runtime.

        Args:
            container_image: Docker image for sandboxing.
            memory_limit: Container memory limit.
            cpu_limit: Container CPU limit.
            network_mode: Container network mode.
            timeout: Execution timeout in seconds.
        """
        self.container_image = container_image
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.network_mode = network_mode
        self.timeout = timeout

        self._assessor = TrustAssessor()

    def is_docker_available(self) -> bool:
        """Check if Docker is available."""
        try:
            result = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                timeout=10,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False

    def check_file_access(
        self,
        file_path: str,
        level: IsolationLevel,
        project_dir: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Check if file access is allowed at given isolation level.

        Returns: (allowed, reason)
        """
        if level == IsolationLevel.AIR_GAPPED:
            return False, "No file access allowed at air-gapped level"

        if level <= IsolationLevel.MONITORED:
            return True, "Full access at trust level"

        # Restricted and Sandboxed: project-only access
        if project_dir:
            project_path = Path(project_dir).resolve()
            target_path = Path(file_path).resolve()

            try:
                target_path.relative_to(project_path)
                return True, "Within project directory"
            except ValueError:
                return False, f"Access denied: outside project directory"

        # No project dir specified, allow current directory
        cwd = Path.cwd().resolve()
        target = Path(file_path).resolve()

        try:
            target.relative_to(cwd)
            return True, "Within working directory"
        except ValueError:
            return False, "Access denied: outside working directory"

    def check_network_access(
        self,
        host: str,
        level: IsolationLevel,
        allowed_hosts: Optional[List[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Check if network access to host is allowed.

        Returns: (allowed, reason)
        """
        if level == IsolationLevel.AIR_GAPPED:
            return False, "No network access at air-gapped level"

        if level <= IsolationLevel.RESTRICTED:
            return True, "Network allowed at trust level"

        # Sandboxed: limited to whitelist
        if allowed_hosts and host in allowed_hosts:
            return True, "Host in allowed list"

        return False, f"Network access denied: {host} not in whitelist"

    def run_sandboxed(
        self,
        command: str,
        level: IsolationLevel,
        project_dir: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> SandboxResult:
        """
        Run a command in sandbox container.

        Args:
            command: Command to execute.
            level: Isolation level.
            project_dir: Project directory to mount.
            env: Environment variables.

        Returns:
            SandboxResult with output.
        """
        if not self.is_docker_available():
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr="Docker not available for sandboxed execution",
                execution_time_ms=0,
            )

        # Build docker command
        docker_cmd = [
            "docker", "run",
            "--rm",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--network={self.network_mode}",
            "--security-opt=no-new-privileges",
        ]

        # Mount project directory for Level 3
        if level == IsolationLevel.SANDBOXED and project_dir:
            docker_cmd.extend(["-v", f"{project_dir}:/workspace:ro"])
            docker_cmd.extend(["-w", "/workspace"])

        # Add environment variables
        if env:
            for key, value in env.items():
                docker_cmd.extend(["-e", f"{key}={value}"])

        # Add image and command
        docker_cmd.append(self.container_image)
        docker_cmd.extend(["sh", "-c", command])

        import time
        start_time = time.time()

        try:
            result = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            execution_time = (time.time() - start_time) * 1000

            return SandboxResult(
                success=result.returncode == 0,
                exit_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                execution_time_ms=execution_time,
            )

        except subprocess.TimeoutExpired:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr=f"Execution timed out after {self.timeout}s",
                execution_time_ms=self.timeout * 1000,
            )

        except Exception as e:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr=str(e),
                execution_time_ms=(time.time() - start_time) * 1000,
            )

    def assess_skill(self, skill_path: Path) -> TrustAssessment:
        """
        Assess trust level for a skill.

        Args:
            skill_path: Path to skill directory.

        Returns:
            TrustAssessment with recommendations.
        """
        return self._assessor.assess(skill_path)

    def get_level_description(self, level: IsolationLevel) -> Dict[str, Any]:
        """Get description of an isolation level."""
        descriptions = {
            IsolationLevel.FULL_TRUST: {
                "name": "Full Trust",
                "file_access": "Unrestricted",
                "network": "Unrestricted",
                "container": False,
                "description": "Signed, verified skills from trusted sources",
            },
            IsolationLevel.MONITORED: {
                "name": "Monitored",
                "file_access": "Unrestricted",
                "network": "Unrestricted",
                "container": False,
                "description": "Full access with enhanced audit logging",
            },
            IsolationLevel.RESTRICTED: {
                "name": "Restricted",
                "file_access": "Project only",
                "network": "Unrestricted",
                "container": False,
                "description": "File access limited to project directory",
            },
            IsolationLevel.SANDBOXED: {
                "name": "Sandboxed",
                "file_access": "Project only (read-only)",
                "network": "Limited",
                "container": True,
                "description": "Docker container with limited access",
            },
            IsolationLevel.AIR_GAPPED: {
                "name": "Air-Gapped",
                "file_access": "None",
                "network": "None",
                "container": True,
                "description": "Fully isolated, requires manual approval",
            },
        }
        return descriptions.get(level, {})
