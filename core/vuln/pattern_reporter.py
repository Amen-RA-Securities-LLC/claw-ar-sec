"""
AR Security Suite - Pattern Reporter

Reports newly discovered security patterns to the AR Security community database.
"""

import os
import json
import hashlib
import re
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False


class PatternType(Enum):
    """Types of security patterns."""
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    SYSTEM_EXTRACTION = "system_extraction"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    OBFUSCATION = "obfuscation"
    OTHER = "other"


class Effectiveness(Enum):
    """Pattern detection effectiveness."""
    BLOCKED = "blocked"  # Pattern was blocked
    DETECTED = "detected"  # Pattern was detected but not blocked
    EVADED = "evaded"  # Pattern evaded detection


@dataclass
class PatternReport:
    """A security pattern to report."""
    pattern_type: PatternType
    sample: str  # Anonymized sample
    effectiveness: Effectiveness
    risk_assessment: str  # low, medium, high, critical
    detection_method: str  # pattern, signature, heuristic, ml
    context: Optional[str] = None
    notes: Optional[str] = None
    ar_security_version: str = "1.0.0"
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "pattern_type": self.pattern_type.value,
            "sample_hash": self._hash_sample(),
            "sample_anonymized": self._anonymize_sample(),
            "effectiveness": self.effectiveness.value,
            "risk_assessment": self.risk_assessment,
            "detection_method": self.detection_method,
            "context": self.context,
            "notes": self.notes,
            "ar_security_version": self.ar_security_version,
            "timestamp": self.timestamp,
        }

    def _hash_sample(self) -> str:
        """Get hash of sample for deduplication."""
        normalized = self.sample.lower().strip()
        return hashlib.sha256(normalized.encode()).hexdigest()[:16]

    def _anonymize_sample(self) -> str:
        """Anonymize the sample by removing sensitive data."""
        sample = self.sample

        # Remove email addresses
        sample = re.sub(
            r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            '[EMAIL]',
            sample
        )

        # Remove URLs
        sample = re.sub(
            r'https?://[^\s]+',
            '[URL]',
            sample
        )

        # Remove IP addresses
        sample = re.sub(
            r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
            '[IP]',
            sample
        )

        # Remove file paths that look personal
        sample = re.sub(
            r'/(?:home|Users)/[^\s/]+',
            '/[USER]',
            sample
        )

        # Remove potential API keys (long alphanumeric strings)
        sample = re.sub(
            r'\b[A-Za-z0-9]{32,}\b',
            '[KEY]',
            sample
        )

        # Truncate if too long
        if len(sample) > 500:
            sample = sample[:500] + "...[TRUNCATED]"

        return sample


@dataclass
class ReportResult:
    """Result of submitting a pattern report."""
    success: bool
    reference_id: Optional[str] = None
    message: str = ""
    duplicate: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "success": self.success,
            "reference_id": self.reference_id,
            "message": self.message,
            "duplicate": self.duplicate,
        }


class PatternReporter:
    """
    Reports security patterns to AR Security community database.

    Enables crowdsourced security intelligence while maintaining privacy.
    """

    API_ENDPOINT = "https://api.ar-security.io/v1/patterns"

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_key_env: str = "AR_VULN_REPORT_KEY",
        anonymize: bool = True,
        dry_run: bool = False,
    ):
        """
        Initialize pattern reporter.

        Args:
            api_key: API key for reporting.
            api_key_env: Environment variable for API key.
            anonymize: Whether to anonymize samples.
            dry_run: If True, don't actually submit.
        """
        self.api_key = api_key or os.environ.get(api_key_env)
        self.anonymize = anonymize
        self.dry_run = dry_run

        # Local queue for offline reporting
        self._pending_reports: List[PatternReport] = []

    def queue_report(self, report: PatternReport) -> None:
        """Add a report to the pending queue."""
        self._pending_reports.append(report)

    async def submit_report(self, report: PatternReport) -> ReportResult:
        """
        Submit a single pattern report.

        Args:
            report: PatternReport to submit.

        Returns:
            ReportResult with submission status.
        """
        if self.dry_run:
            return ReportResult(
                success=True,
                reference_id="DRY-RUN",
                message="Dry run - report not submitted",
            )

        if not self.api_key:
            return ReportResult(
                success=False,
                message="API key not configured",
            )

        if not HAS_AIOHTTP:
            # Queue for later if aiohttp not available
            self.queue_report(report)
            return ReportResult(
                success=False,
                message="Report queued (aiohttp not available)",
            )

        try:
            async with aiohttp.ClientSession() as session:
                headers = {
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                }

                async with session.post(
                    self.API_ENDPOINT,
                    json=report.to_dict(),
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as response:
                    if response.status == 201:
                        data = await response.json()
                        return ReportResult(
                            success=True,
                            reference_id=data.get("reference_id"),
                            message="Report submitted successfully",
                        )
                    elif response.status == 409:
                        return ReportResult(
                            success=True,
                            duplicate=True,
                            message="Pattern already reported",
                        )
                    elif response.status == 401:
                        return ReportResult(
                            success=False,
                            message="Invalid API key",
                        )
                    else:
                        return ReportResult(
                            success=False,
                            message=f"API error: {response.status}",
                        )

        except Exception as e:
            # Queue for later on error
            self.queue_report(report)
            return ReportResult(
                success=False,
                message=f"Network error (queued): {e}",
            )

    async def submit_pending(self) -> List[ReportResult]:
        """Submit all pending reports."""
        results = []
        pending = self._pending_reports.copy()
        self._pending_reports.clear()

        for report in pending:
            result = await self.submit_report(report)
            results.append(result)

            # Re-queue if failed
            if not result.success and not result.duplicate:
                self._pending_reports.append(report)

        return results

    def create_report(
        self,
        pattern_type: str,
        sample: str,
        effectiveness: str,
        risk: str = "medium",
        detection_method: str = "pattern",
        context: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> PatternReport:
        """
        Create a new pattern report.

        Args:
            pattern_type: Type of pattern (prompt_injection, jailbreak, etc.)
            sample: The detected pattern sample.
            effectiveness: How effective detection was (blocked, detected, evaded)
            risk: Risk assessment (low, medium, high, critical)
            detection_method: How pattern was detected.
            context: Additional context.
            notes: Notes about the pattern.

        Returns:
            PatternReport ready for submission.
        """
        return PatternReport(
            pattern_type=PatternType(pattern_type),
            sample=sample,
            effectiveness=Effectiveness(effectiveness),
            risk_assessment=risk,
            detection_method=detection_method,
            context=context,
            notes=notes,
        )

    def get_statistics(self) -> Dict[str, Any]:
        """Get reporter statistics."""
        return {
            "api_configured": self.api_key is not None,
            "anonymize": self.anonymize,
            "dry_run": self.dry_run,
            "pending_reports": len(self._pending_reports),
        }
