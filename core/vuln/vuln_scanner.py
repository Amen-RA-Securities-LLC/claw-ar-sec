"""
AR Security Suite - Vulnerability Scanner

Scans for relevant vulnerabilities and assesses impact on installation.
"""

import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from pathlib import Path

from .cve_client import CVEClient, CVEEntry, CVESeverity


@dataclass
class VulnAlert:
    """Represents a vulnerability alert."""
    cve: CVEEntry
    impact_level: str  # critical, high, medium, low, info
    ar_status: str  # mitigated, detected, review_needed, not_applicable
    recommendations: List[str] = field(default_factory=list)
    affected_components: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "cve": self.cve.to_dict(),
            "impact_level": self.impact_level,
            "ar_status": self.ar_status,
            "recommendations": self.recommendations,
            "affected_components": self.affected_components,
        }


@dataclass
class ScanResult:
    """Result of a vulnerability scan."""
    scan_time: str
    total_cves_checked: int
    relevant_cves: int
    alerts: List[VulnAlert] = field(default_factory=list)
    summary: Dict[str, int] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "scan_time": self.scan_time,
            "total_cves_checked": self.total_cves_checked,
            "relevant_cves": self.relevant_cves,
            "alerts": [a.to_dict() for a in self.alerts],
            "summary": self.summary,
            "errors": self.errors,
        }


class VulnScanner:
    """
    Vulnerability scanner for AI agent security.

    Scans CVE databases and assesses impact on AR Security installation.
    """

    # Keywords for AI agent vulnerabilities
    AI_KEYWORDS = [
        "prompt injection",
        "jailbreak",
        "llm",
        "large language model",
        "ai agent",
        "chatbot",
        "machine learning security",
    ]

    # CWEs relevant to AI security
    RELEVANT_CWES = [
        "CWE-94",   # Code Injection
        "CWE-74",   # Injection
        "CWE-116",  # Encoding
        "CWE-200",  # Information Disclosure
        "CWE-269",  # Privilege Escalation
        "CWE-400",  # Resource Exhaustion
        "CWE-502",  # Deserialization
    ]

    def __init__(
        self,
        cve_client: Optional[CVEClient] = None,
        ar_security_version: str = "1.0.0",
    ):
        """
        Initialize vulnerability scanner.

        Args:
            cve_client: CVE client instance.
            ar_security_version: Current AR Security version.
        """
        self.cve_client = cve_client or CVEClient()
        self.ar_security_version = ar_security_version

        # Components and their mitigation capabilities
        self._components = {
            "ar-prompt-guard": {
                "mitigates": ["CWE-94", "CWE-74"],
                "keywords": ["prompt injection", "jailbreak"],
            },
            "ar-behavior-monitor": {
                "mitigates": ["CWE-200", "CWE-269"],
                "keywords": ["data exfiltration", "privilege escalation"],
            },
            "ar-sandbox": {
                "mitigates": ["CWE-94", "CWE-269", "CWE-400"],
                "keywords": ["code execution", "sandbox escape"],
            },
            "ar-audit": {
                "mitigates": [],
                "keywords": ["logging", "audit"],
            },
        }

    def _assess_ar_status(self, cve: CVEEntry) -> str:
        """
        Assess AR Security status for a CVE.

        Returns: mitigated, detected, review_needed, not_applicable
        """
        # Check if any component mitigates this CVE
        for component, info in self._components.items():
            # Check CWE match
            for cwe in cve.cwe_ids:
                if cwe in info["mitigates"]:
                    return "mitigated"

            # Check keyword match in description
            desc_lower = cve.description.lower()
            for keyword in info["keywords"]:
                if keyword in desc_lower:
                    return "detected"

        # Check if it's AI-related at all
        desc_lower = cve.description.lower()
        for keyword in self.AI_KEYWORDS:
            if keyword in desc_lower:
                return "review_needed"

        return "not_applicable"

    def _get_affected_components(self, cve: CVEEntry) -> List[str]:
        """Get list of AR Security components affected by a CVE."""
        affected = []
        desc_lower = cve.description.lower()

        for component, info in self._components.items():
            # Check keyword match
            for keyword in info["keywords"]:
                if keyword in desc_lower:
                    affected.append(component)
                    break

        return affected

    def _get_recommendations(self, cve: CVEEntry, status: str) -> List[str]:
        """Get recommendations for a CVE."""
        recommendations = []

        if status == "mitigated":
            recommendations.append("Vulnerability is mitigated by AR Security")
            recommendations.append("Ensure AR Security is up to date")
        elif status == "detected":
            recommendations.append("AR Security can detect exploitation attempts")
            recommendations.append("Enable block mode for enhanced protection")
            recommendations.append("Review audit logs for suspicious activity")
        elif status == "review_needed":
            recommendations.append("Review CVE details for potential impact")
            recommendations.append("Check AR Security release notes for updates")
            recommendations.append("Consider additional monitoring")

        # Add severity-specific recommendations
        if cve.severity in (CVESeverity.CRITICAL, CVESeverity.HIGH):
            recommendations.append("Prioritize remediation due to severity")

        return recommendations

    def _calculate_impact_level(
        self,
        cve: CVEEntry,
        status: str,
    ) -> str:
        """Calculate impact level considering mitigation status."""
        base_impact = {
            CVESeverity.CRITICAL: "critical",
            CVESeverity.HIGH: "high",
            CVESeverity.MEDIUM: "medium",
            CVESeverity.LOW: "low",
            CVESeverity.INFO: "info",
            CVESeverity.UNKNOWN: "medium",
        }.get(cve.severity, "medium")

        # Reduce impact if mitigated
        if status == "mitigated":
            reduction = {
                "critical": "medium",
                "high": "low",
                "medium": "low",
                "low": "info",
            }
            return reduction.get(base_impact, base_impact)

        # Reduce slightly if detected
        if status == "detected":
            reduction = {
                "critical": "high",
                "high": "medium",
            }
            return reduction.get(base_impact, base_impact)

        return base_impact

    async def scan(
        self,
        severity_threshold: CVESeverity = CVESeverity.MEDIUM,
        since_days: int = 30,
        include_all: bool = False,
    ) -> ScanResult:
        """
        Perform vulnerability scan.

        Args:
            severity_threshold: Minimum severity to include.
            since_days: Look back this many days.
            include_all: Include non-AI vulnerabilities.

        Returns:
            ScanResult with alerts and summary.
        """
        scan_start = datetime.utcnow()
        errors = []
        alerts = []

        # Calculate date range
        since = datetime.utcnow() - timedelta(days=since_days)

        # Search for AI-related CVEs
        try:
            cves = await self.cve_client.search_ai_cves(
                severity=severity_threshold,
                since=since,
                limit=100,
            )
        except Exception as e:
            errors.append(f"CVE search error: {e}")
            cves = []

        # Assess each CVE
        for cve in cves:
            status = self._assess_ar_status(cve)

            # Skip non-applicable unless include_all
            if status == "not_applicable" and not include_all:
                continue

            impact = self._calculate_impact_level(cve, status)
            affected = self._get_affected_components(cve)
            recommendations = self._get_recommendations(cve, status)

            alert = VulnAlert(
                cve=cve,
                impact_level=impact,
                ar_status=status,
                recommendations=recommendations,
                affected_components=affected,
            )
            alerts.append(alert)

        # Sort by impact
        impact_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        alerts.sort(key=lambda a: impact_order.get(a.impact_level, 5))

        # Build summary
        summary = {
            "critical": sum(1 for a in alerts if a.impact_level == "critical"),
            "high": sum(1 for a in alerts if a.impact_level == "high"),
            "medium": sum(1 for a in alerts if a.impact_level == "medium"),
            "low": sum(1 for a in alerts if a.impact_level == "low"),
            "info": sum(1 for a in alerts if a.impact_level == "info"),
            "mitigated": sum(1 for a in alerts if a.ar_status == "mitigated"),
            "detected": sum(1 for a in alerts if a.ar_status == "detected"),
            "review_needed": sum(1 for a in alerts if a.ar_status == "review_needed"),
        }

        return ScanResult(
            scan_time=scan_start.isoformat(),
            total_cves_checked=len(cves),
            relevant_cves=len(alerts),
            alerts=alerts,
            summary=summary,
            errors=errors,
        )

    async def assess_cve(self, cve_id: str) -> Optional[VulnAlert]:
        """
        Assess a specific CVE.

        Args:
            cve_id: CVE identifier.

        Returns:
            VulnAlert or None if not found.
        """
        cve = await self.cve_client.get_cve(cve_id)
        if not cve:
            return None

        status = self._assess_ar_status(cve)
        impact = self._calculate_impact_level(cve, status)
        affected = self._get_affected_components(cve)
        recommendations = self._get_recommendations(cve, status)

        return VulnAlert(
            cve=cve,
            impact_level=impact,
            ar_status=status,
            recommendations=recommendations,
            affected_components=affected,
        )

    def get_statistics(self) -> Dict[str, Any]:
        """Get scanner statistics."""
        return {
            "ar_security_version": self.ar_security_version,
            "components": list(self._components.keys()),
            "ai_keywords": self.AI_KEYWORDS,
            "relevant_cwes": self.RELEVANT_CWES,
            "cve_client_stats": self.cve_client.get_statistics(),
        }
