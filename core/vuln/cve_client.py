"""
AR Security Suite - CVE Database Client

Provides access to CVE databases for AI agent vulnerability intelligence.
"""

import os
import json
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False


class CVESeverity(Enum):
    """CVE severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_cvss(cls, score: float) -> "CVESeverity":
        """Convert CVSS score to severity."""
        if score >= 9.0:
            return cls.CRITICAL
        elif score >= 7.0:
            return cls.HIGH
        elif score >= 4.0:
            return cls.MEDIUM
        elif score > 0:
            return cls.LOW
        else:
            return cls.UNKNOWN


@dataclass
class CVEEntry:
    """Represents a CVE entry."""
    cve_id: str
    title: str
    description: str
    severity: CVESeverity
    cvss_score: Optional[float] = None
    published: Optional[str] = None
    modified: Optional[str] = None
    references: List[str] = field(default_factory=list)
    affected_products: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    mitigation: Optional[str] = None
    ar_security_status: Optional[str] = None  # mitigated, detected, review_needed

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "cvss_score": self.cvss_score,
            "published": self.published,
            "modified": self.modified,
            "references": self.references,
            "affected_products": self.affected_products,
            "cwe_ids": self.cwe_ids,
            "tags": self.tags,
            "mitigation": self.mitigation,
            "ar_security_status": self.ar_security_status,
        }

    @classmethod
    def from_nvd(cls, nvd_data: Dict) -> "CVEEntry":
        """Create from NVD API response."""
        cve = nvd_data.get("cve", {})
        metrics = nvd_data.get("metrics", {})

        # Get CVSS score
        cvss_score = None
        severity = CVESeverity.UNKNOWN

        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
            cvss_score = cvss_data.get("baseScore")
            severity = CVESeverity.from_cvss(cvss_score or 0)
        elif "cvssMetricV2" in metrics:
            cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
            cvss_score = cvss_data.get("baseScore")
            severity = CVESeverity.from_cvss(cvss_score or 0)

        # Get description
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        # Get references
        references = [
            ref.get("url", "")
            for ref in cve.get("references", [])
        ]

        # Get CWE IDs
        cwe_ids = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if desc.get("value", "").startswith("CWE-"):
                    cwe_ids.append(desc["value"])

        return cls(
            cve_id=cve.get("id", ""),
            title=description[:100] + "..." if len(description) > 100 else description,
            description=description,
            severity=severity,
            cvss_score=cvss_score,
            published=nvd_data.get("published"),
            modified=nvd_data.get("lastModified"),
            references=references,
            cwe_ids=cwe_ids,
        )


class CVEClient:
    """
    Client for querying CVE databases.

    Supports NVD (National Vulnerability Database) and
    custom AI security vulnerability feeds.
    """

    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    AI_KEYWORDS = [
        "llm", "large language model", "ai agent", "chatgpt",
        "claude", "prompt injection", "jailbreak", "machine learning",
        "artificial intelligence", "neural network", "transformer"
    ]

    def __init__(
        self,
        cache_dir: Optional[Path] = None,
        cache_ttl: int = 3600,
        nvd_api_key: Optional[str] = None,
    ):
        """
        Initialize CVE client.

        Args:
            cache_dir: Directory for caching CVE data.
            cache_ttl: Cache time-to-live in seconds.
            nvd_api_key: Optional NVD API key for higher rate limits.
        """
        self.cache_dir = cache_dir or Path.home() / ".ar-security" / "cve-cache"
        self.cache_ttl = cache_ttl
        self.nvd_api_key = nvd_api_key or os.environ.get("NVD_API_KEY")

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._cache: Dict[str, Any] = {}

    def _get_cache_path(self, key: str) -> Path:
        """Get cache file path for a key."""
        import hashlib
        hash_key = hashlib.md5(key.encode()).hexdigest()
        return self.cache_dir / f"{hash_key}.json"

    def _load_from_cache(self, key: str) -> Optional[Any]:
        """Load data from cache if valid."""
        cache_path = self._get_cache_path(key)

        if not cache_path.exists():
            return None

        try:
            with open(cache_path) as f:
                data = json.load(f)

            # Check TTL
            cached_at = datetime.fromisoformat(data.get("cached_at", ""))
            if datetime.utcnow() - cached_at > timedelta(seconds=self.cache_ttl):
                return None

            return data.get("data")

        except (json.JSONDecodeError, ValueError, KeyError):
            return None

    def _save_to_cache(self, key: str, data: Any) -> None:
        """Save data to cache."""
        cache_path = self._get_cache_path(key)

        cache_entry = {
            "cached_at": datetime.utcnow().isoformat(),
            "data": data,
        }

        with open(cache_path, "w") as f:
            json.dump(cache_entry, f)

    async def search_nvd(
        self,
        keywords: Optional[List[str]] = None,
        cwe_id: Optional[str] = None,
        severity: Optional[CVESeverity] = None,
        since: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[CVEEntry]:
        """
        Search NVD for CVEs.

        Args:
            keywords: Keywords to search for.
            cwe_id: Filter by CWE ID.
            severity: Minimum severity level.
            since: Only CVEs published after this date.
            limit: Maximum results to return.

        Returns:
            List of matching CVE entries.
        """
        if not HAS_AIOHTTP:
            # Return mock data if aiohttp not available
            return self._get_mock_cves()

        # Build query parameters
        params = {
            "resultsPerPage": min(limit, 100),
        }

        if keywords:
            params["keywordSearch"] = " ".join(keywords)

        if cwe_id:
            params["cweId"] = cwe_id

        if since:
            params["pubStartDate"] = since.strftime("%Y-%m-%dT00:00:00.000")

        # Check cache
        cache_key = f"nvd:{json.dumps(params, sort_keys=True)}"
        cached = self._load_from_cache(cache_key)
        if cached:
            return [CVEEntry(**e) for e in cached]

        # Make API request
        headers = {}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    self.NVD_API_URL,
                    params=params,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as response:
                    if response.status != 200:
                        return []

                    data = await response.json()

        except Exception:
            return []

        # Parse results
        entries = []
        for vuln in data.get("vulnerabilities", []):
            entry = CVEEntry.from_nvd(vuln)

            # Filter by severity if specified
            if severity:
                severity_order = [
                    CVESeverity.INFO,
                    CVESeverity.LOW,
                    CVESeverity.MEDIUM,
                    CVESeverity.HIGH,
                    CVESeverity.CRITICAL,
                ]
                if severity_order.index(entry.severity) < severity_order.index(severity):
                    continue

            entries.append(entry)

        # Cache results
        self._save_to_cache(cache_key, [e.to_dict() for e in entries])

        return entries

    async def search_ai_cves(
        self,
        severity: Optional[CVESeverity] = None,
        since: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[CVEEntry]:
        """
        Search for AI/LLM-related CVEs.

        Convenience method that searches for AI-related keywords.
        """
        all_entries = []

        # Search for each AI keyword
        for keyword in self.AI_KEYWORDS[:5]:  # Limit to avoid rate limiting
            entries = await self.search_nvd(
                keywords=[keyword],
                severity=severity,
                since=since,
                limit=limit // 5,
            )
            all_entries.extend(entries)

            # Small delay to avoid rate limiting
            await asyncio.sleep(0.5)

        # Deduplicate
        seen_ids = set()
        unique_entries = []
        for entry in all_entries:
            if entry.cve_id not in seen_ids:
                seen_ids.add(entry.cve_id)
                unique_entries.append(entry)

        return unique_entries[:limit]

    async def get_cve(self, cve_id: str) -> Optional[CVEEntry]:
        """
        Get a specific CVE by ID.

        Args:
            cve_id: CVE identifier (e.g., "CVE-2024-1234")

        Returns:
            CVEEntry or None if not found.
        """
        if not HAS_AIOHTTP:
            return None

        cache_key = f"cve:{cve_id}"
        cached = self._load_from_cache(cache_key)
        if cached:
            return CVEEntry(**cached)

        headers = {}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    self.NVD_API_URL,
                    params={"cveId": cve_id},
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as response:
                    if response.status != 200:
                        return None

                    data = await response.json()

        except Exception:
            return None

        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            return None

        entry = CVEEntry.from_nvd(vulnerabilities[0])
        self._save_to_cache(cache_key, entry.to_dict())

        return entry

    def _get_mock_cves(self) -> List[CVEEntry]:
        """Return mock CVE data for testing."""
        return [
            CVEEntry(
                cve_id="CVE-2024-XXXX",
                title="Prompt Injection in AI Agent Framework",
                description="A prompt injection vulnerability allows attackers to override system instructions...",
                severity=CVESeverity.HIGH,
                cvss_score=8.1,
                published="2024-12-01T00:00:00Z",
                cwe_ids=["CWE-94"],
                tags=["ai", "prompt-injection", "llm"],
                ar_security_status="mitigated",
            ),
            CVEEntry(
                cve_id="CVE-2024-YYYY",
                title="Jailbreak via Unicode Smuggling",
                description="Special unicode characters can bypass content filtering...",
                severity=CVESeverity.MEDIUM,
                cvss_score=5.3,
                published="2024-11-15T00:00:00Z",
                cwe_ids=["CWE-116"],
                tags=["ai", "jailbreak", "unicode"],
                ar_security_status="detected",
            ),
        ]

    def get_statistics(self) -> Dict[str, Any]:
        """Get client statistics."""
        cache_files = list(self.cache_dir.glob("*.json"))
        total_size = sum(f.stat().st_size for f in cache_files)

        return {
            "cache_entries": len(cache_files),
            "cache_size_bytes": total_size,
            "cache_ttl_seconds": self.cache_ttl,
            "api_key_configured": self.nvd_api_key is not None,
        }
