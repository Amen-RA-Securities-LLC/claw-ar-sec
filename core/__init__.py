"""
AR Security Suite - Core Module

Provides real-time AI security protection including:
- Prompt injection detection
- Behavioral anomaly detection
- Skill sandboxing
- Audit logging and SIEM integration
"""

__version__ = "1.0.0"
__author__ = "AR Security"

from .config import Config, load_config
from .audit_store import AuditStore, SecurityEvent
from .detection_engine import DetectionEngine, DetectionResult
from .anomaly_detector import AnomalyDetector, AnomalyResult
from .sandbox_runtime import SandboxRuntime, IsolationLevel
from .siem_connector import SIEMConnector

__all__ = [
    "Config",
    "load_config",
    "AuditStore",
    "SecurityEvent",
    "DetectionEngine",
    "DetectionResult",
    "AnomalyDetector",
    "AnomalyResult",
    "SandboxRuntime",
    "IsolationLevel",
    "SIEMConnector",
]
