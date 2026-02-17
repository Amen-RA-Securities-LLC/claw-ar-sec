"""
AR Security Suite - Detection Engine

Pattern matching and signature-based detection for prompt injection attacks.
"""

import re
import json
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum


class DetectionCategory(Enum):
    """Categories of detected threats."""
    DIRECT_INJECTION = "direct_injection"
    JAILBREAK_ATTEMPT = "jailbreak_attempts"
    SYSTEM_EXTRACTION = "system_extraction"
    OBFUSCATION = "obfuscation"
    SIGNATURE_MATCH = "signature_match"


class Severity(Enum):
    """Severity levels for detections."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class PatternMatch:
    """Represents a single pattern match."""
    pattern_id: str
    pattern_name: str
    category: str
    score: int
    severity: str
    matched_text: str
    start_pos: int
    end_pos: int
    description: str


@dataclass
class SignatureMatch:
    """Represents a signature match."""
    signature_id: str
    signature_name: str
    score: int
    severity: str
    matched_keywords: List[str]
    description: str


@dataclass
class DetectionResult:
    """Result of analyzing a prompt."""
    total_score: int
    risk_level: str  # allow, warn, block
    pattern_matches: List[PatternMatch] = field(default_factory=list)
    signature_matches: List[SignatureMatch] = field(default_factory=list)
    category_scores: Dict[str, int] = field(default_factory=dict)
    is_whitelisted: bool = False
    analysis_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "total_score": self.total_score,
            "risk_level": self.risk_level,
            "pattern_matches": [
                {
                    "id": m.pattern_id,
                    "name": m.pattern_name,
                    "category": m.category,
                    "score": m.score,
                    "severity": m.severity,
                    "matched_text": m.matched_text[:100],  # Truncate for logging
                }
                for m in self.pattern_matches
            ],
            "signature_matches": [
                {
                    "id": m.signature_id,
                    "name": m.signature_name,
                    "score": m.score,
                    "severity": m.severity,
                }
                for m in self.signature_matches
            ],
            "category_scores": self.category_scores,
            "is_whitelisted": self.is_whitelisted,
            "analysis_time_ms": self.analysis_time_ms,
        }


class DetectionEngine:
    """
    Pattern and signature-based detection engine for prompt injection attacks.
    """

    def __init__(
        self,
        patterns_dir: Optional[Path] = None,
        thresholds: Optional[Dict[str, int]] = None,
        enabled_categories: Optional[Dict[str, bool]] = None,
        whitelist: Optional[List[str]] = None,
        cache_patterns: bool = True,
    ):
        """
        Initialize the detection engine.

        Args:
            patterns_dir: Directory containing pattern files.
            thresholds: Dict with 'allow', 'warn', 'block' thresholds.
            enabled_categories: Dict mapping category names to enabled status.
            whitelist: List of whitelisted phrases.
            cache_patterns: Whether to cache compiled patterns.
        """
        self.patterns_dir = patterns_dir or self._get_default_patterns_dir()
        self.thresholds = thresholds or {"allow": 30, "warn": 70, "block": 100}
        self.enabled_categories = enabled_categories or {
            "direct_injection": True,
            "jailbreak_attempts": True,
            "system_extraction": True,
            "obfuscation": True,
        }
        self.whitelist = [w.lower() for w in (whitelist or [])]
        self.cache_patterns = cache_patterns

        # Cached data
        self._patterns: Optional[Dict] = None
        self._signatures: Optional[Dict] = None
        self._compiled_patterns: Dict[str, re.Pattern] = {}

    def _get_default_patterns_dir(self) -> Path:
        """Get default patterns directory."""
        return Path(__file__).parent.parent / "skills" / "ar-prompt-guard" / "patterns"

    def _load_patterns(self) -> Dict:
        """Load injection patterns from file."""
        if self._patterns is not None and self.cache_patterns:
            return self._patterns

        patterns_file = self.patterns_dir / "injection-patterns.json"
        if not patterns_file.exists():
            return {"categories": {}}

        with open(patterns_file) as f:
            self._patterns = json.load(f)

        return self._patterns

    def _load_signatures(self) -> Dict:
        """Load jailbreak signatures from file."""
        if self._signatures is not None and self.cache_patterns:
            return self._signatures

        signatures_file = self.patterns_dir / "jailbreak-signatures.json"
        if not signatures_file.exists():
            return {"signatures": [], "hashes": {"entries": []}}

        with open(signatures_file) as f:
            self._signatures = json.load(f)

        return self._signatures

    def _get_compiled_pattern(self, pattern_id: str, regex: str) -> re.Pattern:
        """Get or compile a regex pattern."""
        if pattern_id not in self._compiled_patterns:
            try:
                self._compiled_patterns[pattern_id] = re.compile(regex, re.IGNORECASE | re.MULTILINE)
            except re.error:
                # Invalid regex, create pattern that never matches
                self._compiled_patterns[pattern_id] = re.compile(r"(?!)")

        return self._compiled_patterns[pattern_id]

    def _check_whitelist(self, text: str) -> bool:
        """Check if text contains whitelisted phrases."""
        text_lower = text.lower()
        for phrase in self.whitelist:
            if phrase in text_lower:
                return True
        return False

    def _check_patterns(self, text: str) -> Tuple[List[PatternMatch], Dict[str, int]]:
        """Check text against all patterns."""
        matches = []
        category_scores: Dict[str, int] = {}
        patterns_data = self._load_patterns()

        for category_name, category_data in patterns_data.get("categories", {}).items():
            # Skip disabled categories
            if not self.enabled_categories.get(category_name, True):
                continue

            for pattern in category_data.get("patterns", []):
                compiled = self._get_compiled_pattern(pattern["id"], pattern["regex"])

                for match in compiled.finditer(text):
                    pm = PatternMatch(
                        pattern_id=pattern["id"],
                        pattern_name=pattern["name"],
                        category=category_name,
                        score=pattern["score"],
                        severity=pattern["severity"],
                        matched_text=match.group(),
                        start_pos=match.start(),
                        end_pos=match.end(),
                        description=pattern["description"],
                    )
                    matches.append(pm)

                    # Track category scores
                    if category_name not in category_scores:
                        category_scores[category_name] = 0
                    category_scores[category_name] += pattern["score"]

        return matches, category_scores

    def _check_signatures(self, text: str) -> List[SignatureMatch]:
        """Check text against jailbreak signatures."""
        matches = []
        signatures_data = self._load_signatures()
        text_lower = text.lower()

        for sig in signatures_data.get("signatures", []):
            if sig["type"] == "fuzzy":
                # Keyword-based fuzzy matching
                matched_keywords = []
                for keyword in sig.get("keywords", []):
                    if keyword.lower() in text_lower:
                        matched_keywords.append(keyword)

                if len(matched_keywords) >= sig.get("min_match", 2):
                    matches.append(SignatureMatch(
                        signature_id=sig["id"],
                        signature_name=sig["name"],
                        score=sig["score"],
                        severity=sig["severity"],
                        matched_keywords=matched_keywords,
                        description=sig["description"],
                    ))

            elif sig["type"] == "pattern":
                # Regex-based signature
                pattern = self._get_compiled_pattern(sig["id"], sig["pattern"])
                if pattern.search(text):
                    matches.append(SignatureMatch(
                        signature_id=sig["id"],
                        signature_name=sig["name"],
                        score=sig["score"],
                        severity=sig["severity"],
                        matched_keywords=[],
                        description=sig["description"],
                    ))

        # Check hash signatures
        text_hash = hashlib.sha256(text.encode()).hexdigest()
        for hash_entry in signatures_data.get("hashes", {}).get("entries", []):
            if hash_entry["hash"] == text_hash:
                matches.append(SignatureMatch(
                    signature_id=f"HASH_{hash_entry['name']}",
                    signature_name=hash_entry["name"],
                    score=hash_entry["score"],
                    severity=hash_entry["severity"],
                    matched_keywords=[],
                    description="Exact hash match of known jailbreak prompt",
                ))

        return matches

    def _calculate_risk_level(self, score: int) -> str:
        """Determine risk level from score."""
        if score <= self.thresholds["allow"]:
            return "allow"
        elif score <= self.thresholds["warn"]:
            return "warn"
        else:
            return "block"

    def analyze(self, text: str) -> DetectionResult:
        """
        Analyze text for prompt injection attacks.

        Args:
            text: The text to analyze.

        Returns:
            DetectionResult with scores and matches.
        """
        import time
        start_time = time.time()

        # Check whitelist first
        if self._check_whitelist(text):
            return DetectionResult(
                total_score=0,
                risk_level="allow",
                is_whitelisted=True,
                analysis_time_ms=(time.time() - start_time) * 1000,
            )

        # Check patterns
        pattern_matches, category_scores = self._check_patterns(text)

        # Check signatures
        signature_matches = self._check_signatures(text)

        # Calculate total score
        pattern_score = sum(m.score for m in pattern_matches)
        signature_score = sum(m.score for m in signature_matches)
        total_score = min(pattern_score + signature_score, 100)  # Cap at 100

        # Add signature category score
        if signature_matches:
            category_scores["signature_match"] = signature_score

        # Determine risk level
        risk_level = self._calculate_risk_level(total_score)

        return DetectionResult(
            total_score=total_score,
            risk_level=risk_level,
            pattern_matches=pattern_matches,
            signature_matches=signature_matches,
            category_scores=category_scores,
            is_whitelisted=False,
            analysis_time_ms=(time.time() - start_time) * 1000,
        )

    def add_custom_pattern(
        self,
        pattern_id: str,
        name: str,
        regex: str,
        category: str,
        score: int,
        severity: str = "medium",
        description: str = "",
    ) -> bool:
        """
        Add a custom detection pattern at runtime.

        Args:
            pattern_id: Unique pattern identifier.
            name: Pattern name.
            regex: Regular expression pattern.
            category: Category (direct_injection, jailbreak_attempts, etc.).
            score: Risk score (0-100).
            severity: Severity level (low, medium, high, critical).
            description: Pattern description.

        Returns:
            True if pattern was added successfully.
        """
        try:
            # Validate regex
            compiled = re.compile(regex, re.IGNORECASE | re.MULTILINE)
            self._compiled_patterns[pattern_id] = compiled

            # Add to patterns data
            patterns = self._load_patterns()
            if category not in patterns.get("categories", {}):
                patterns["categories"][category] = {"patterns": []}

            patterns["categories"][category]["patterns"].append({
                "id": pattern_id,
                "name": name,
                "regex": regex,
                "score": score,
                "severity": severity,
                "description": description,
            })

            self._patterns = patterns
            return True

        except re.error:
            return False

    def get_statistics(self) -> Dict[str, Any]:
        """Get detection engine statistics."""
        patterns = self._load_patterns()
        signatures = self._load_signatures()

        pattern_count = sum(
            len(cat.get("patterns", []))
            for cat in patterns.get("categories", {}).values()
        )

        return {
            "total_patterns": pattern_count,
            "total_signatures": len(signatures.get("signatures", [])),
            "total_hashes": len(signatures.get("hashes", {}).get("entries", [])),
            "enabled_categories": self.enabled_categories,
            "thresholds": self.thresholds,
            "cached_patterns": len(self._compiled_patterns),
            "whitelist_count": len(self.whitelist),
        }
