"""
AR Security Suite - Configuration Management

Handles loading, validation, and access to configuration settings.
"""

import os
import json
from pathlib import Path
from typing import Any, Optional
from dataclasses import dataclass, field

import yaml
import jsonschema


@dataclass
class ThresholdConfig:
    """Threshold configuration for detection scoring."""
    allow: int = 30
    warn: int = 70
    block: int = 100


@dataclass
class PromptGuardConfig:
    """Prompt injection detection configuration."""
    enabled: bool = True
    mode: str = "monitor"  # monitor, warn, block
    thresholds: ThresholdConfig = field(default_factory=ThresholdConfig)
    categories: dict = field(default_factory=lambda: {
        "direct_injection": True,
        "jailbreak_attempts": True,
        "system_extraction": True,
        "obfuscation": True,
    })
    custom_patterns_file: Optional[str] = None
    whitelist: list = field(default_factory=list)
    warn_message: str = "[AR Security] Potential prompt injection detected. Proceeding with caution."
    block_message: str = "[AR Security] Message blocked due to detected prompt injection attempt."


@dataclass
class BehaviorMonitorConfig:
    """Behavioral anomaly detection configuration."""
    enabled: bool = True
    mode: str = "monitor"
    baseline_learning: bool = True
    baseline_learning_days: int = 7
    anomaly_threshold: float = 2.0
    monitored_tools: list = field(default_factory=lambda: ["Bash", "Read", "Write", "Edit", "WebFetch"])
    sensitive_paths: list = field(default_factory=list)
    dangerous_commands: list = field(default_factory=list)
    exfiltration_patterns: list = field(default_factory=list)


@dataclass
class SandboxConfig:
    """Skill sandboxing configuration."""
    enabled: bool = True
    default_level: int = 1
    auto_assessment: bool = True
    trust_weights: dict = field(default_factory=lambda: {
        "signature": 0.30,
        "reputation": 0.30,
        "static_analysis": 0.40,
    })
    trusted_sources: list = field(default_factory=lambda: ["anthropic", "ar-security"])
    container_image: str = "ar-security/sandbox:latest"
    container_memory_limit: str = "512m"
    container_cpu_limit: str = "0.5"
    container_network: str = "none"
    container_timeout: int = 300


@dataclass
class AuditConfig:
    """Audit logging configuration."""
    enabled: bool = True
    storage_type: str = "sqlite"
    storage_path: str = "~/.ar-security/audit.db"
    retention_days: int = 7
    events: list = field(default_factory=lambda: [
        "INJECTION_DETECTED", "INJECTION_BLOCKED",
        "ANOMALY_DETECTED", "ANOMALY_BLOCKED",
        "SANDBOX_CREATED", "SANDBOX_VIOLATION",
        "POLICY_VIOLATION", "SESSION_START", "SESSION_END"
    ])
    include_content: bool = False
    compression: bool = True


@dataclass
class SIEMConfig:
    """SIEM integration configuration."""
    enabled: bool = False
    adapter: Optional[str] = None
    endpoint: Optional[str] = None
    format: str = "cef"
    batch_size: int = 100
    flush_interval: int = 30
    tls_enabled: bool = True
    tls_verify: bool = True
    tls_cert_path: Optional[str] = None
    auth_type: Optional[str] = None
    auth_token_env: str = "AR_SIEM_TOKEN"
    retry_max_attempts: int = 3
    retry_backoff_seconds: int = 5


@dataclass
class PerformanceConfig:
    """Performance configuration."""
    hook_timeout: int = 5
    max_pattern_length: int = 10000
    cache_patterns: bool = True
    async_logging: bool = True


@dataclass
class Config:
    """Main configuration container."""
    enabled: bool = True
    log_level: str = "INFO"
    data_dir: str = "~/.ar-security"
    session_tracking: bool = True

    prompt_guard: PromptGuardConfig = field(default_factory=PromptGuardConfig)
    behavior_monitor: BehaviorMonitorConfig = field(default_factory=BehaviorMonitorConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    siem: SIEMConfig = field(default_factory=SIEMConfig)
    performance: PerformanceConfig = field(default_factory=PerformanceConfig)

    def get_data_path(self) -> Path:
        """Get expanded data directory path."""
        return Path(os.path.expanduser(self.data_dir))

    def get_audit_db_path(self) -> Path:
        """Get expanded audit database path."""
        return Path(os.path.expanduser(self.audit.storage_path))


def _load_schema() -> dict:
    """Load the JSON schema for configuration validation."""
    schema_path = Path(__file__).parent.parent / "config" / "schemas" / "config-schema.json"
    if schema_path.exists():
        with open(schema_path) as f:
            return json.load(f)
    return {}


def _dict_to_config(data: dict) -> Config:
    """Convert a dictionary to a Config object."""
    config = Config()

    # General settings
    general = data.get("general", {})
    config.enabled = general.get("enabled", True)
    config.log_level = general.get("log_level", "INFO")
    config.data_dir = general.get("data_dir", "~/.ar-security")
    config.session_tracking = general.get("session_tracking", True)

    # Prompt Guard
    pg = data.get("prompt_guard", {})
    config.prompt_guard = PromptGuardConfig(
        enabled=pg.get("enabled", True),
        mode=pg.get("mode", "monitor"),
        thresholds=ThresholdConfig(
            allow=pg.get("thresholds", {}).get("allow", 30),
            warn=pg.get("thresholds", {}).get("warn", 70),
            block=pg.get("thresholds", {}).get("block", 100),
        ),
        categories=pg.get("categories", {
            "direct_injection": True,
            "jailbreak_attempts": True,
            "system_extraction": True,
            "obfuscation": True,
        }),
        custom_patterns_file=pg.get("custom_patterns_file"),
        whitelist=pg.get("whitelist", []),
        warn_message=pg.get("response", {}).get("warn_message",
            "[AR Security] Potential prompt injection detected. Proceeding with caution."),
        block_message=pg.get("response", {}).get("block_message",
            "[AR Security] Message blocked due to detected prompt injection attempt."),
    )

    # Behavior Monitor
    bm = data.get("behavior_monitor", {})
    config.behavior_monitor = BehaviorMonitorConfig(
        enabled=bm.get("enabled", True),
        mode=bm.get("mode", "monitor"),
        baseline_learning=bm.get("baseline_learning", True),
        baseline_learning_days=bm.get("baseline_learning_days", 7),
        anomaly_threshold=bm.get("anomaly_threshold", 2.0),
        monitored_tools=bm.get("monitored_tools", ["Bash", "Read", "Write", "Edit", "WebFetch"]),
        sensitive_paths=bm.get("sensitive_paths", []),
        dangerous_commands=bm.get("dangerous_commands", []),
        exfiltration_patterns=bm.get("exfiltration_patterns", []),
    )

    # Sandbox
    sb = data.get("sandbox", {})
    container = sb.get("container", {})
    config.sandbox = SandboxConfig(
        enabled=sb.get("enabled", True),
        default_level=sb.get("default_level", 1),
        auto_assessment=sb.get("auto_assessment", True),
        trust_weights=sb.get("trust_weights", {
            "signature": 0.30,
            "reputation": 0.30,
            "static_analysis": 0.40,
        }),
        trusted_sources=sb.get("trusted_sources", ["anthropic", "ar-security"]),
        container_image=container.get("image", "ar-security/sandbox:latest"),
        container_memory_limit=container.get("memory_limit", "512m"),
        container_cpu_limit=container.get("cpu_limit", "0.5"),
        container_network=container.get("network", "none"),
        container_timeout=container.get("timeout", 300),
    )

    # Audit
    au = data.get("audit", {})
    storage = au.get("storage", {})
    config.audit = AuditConfig(
        enabled=au.get("enabled", True),
        storage_type=storage.get("type", "sqlite"),
        storage_path=storage.get("path", "~/.ar-security/audit.db"),
        retention_days=storage.get("retention_days", 7),
        events=au.get("events", [
            "INJECTION_DETECTED", "INJECTION_BLOCKED",
            "ANOMALY_DETECTED", "ANOMALY_BLOCKED",
            "SANDBOX_CREATED", "SANDBOX_VIOLATION",
            "POLICY_VIOLATION", "SESSION_START", "SESSION_END"
        ]),
        include_content=au.get("include_content", False),
        compression=au.get("compression", True),
    )

    # SIEM
    si = data.get("siem", {})
    tls = si.get("tls", {})
    auth = si.get("auth", {})
    retry = si.get("retry", {})
    config.siem = SIEMConfig(
        enabled=si.get("enabled", False),
        adapter=si.get("adapter"),
        endpoint=si.get("endpoint"),
        format=si.get("format", "cef"),
        batch_size=si.get("batch_size", 100),
        flush_interval=si.get("flush_interval", 30),
        tls_enabled=tls.get("enabled", True),
        tls_verify=tls.get("verify", True),
        tls_cert_path=tls.get("cert_path"),
        auth_type=auth.get("type"),
        auth_token_env=auth.get("token_env", "AR_SIEM_TOKEN"),
        retry_max_attempts=retry.get("max_attempts", 3),
        retry_backoff_seconds=retry.get("backoff_seconds", 5),
    )

    # Performance
    pf = data.get("performance", {})
    config.performance = PerformanceConfig(
        hook_timeout=pf.get("hook_timeout", 5),
        max_pattern_length=pf.get("max_pattern_length", 10000),
        cache_patterns=pf.get("cache_patterns", True),
        async_logging=pf.get("async_logging", True),
    )

    return config


def load_config(config_path: Optional[str] = None) -> Config:
    """
    Load configuration from file.

    Args:
        config_path: Path to config file. If None, searches default locations.

    Returns:
        Config object with loaded settings.

    Raises:
        jsonschema.ValidationError: If config fails schema validation.
    """
    # Default search paths
    search_paths = [
        Path(config_path) if config_path else None,
        Path.cwd() / ".ar-security.yaml",
        Path.cwd() / ".ar-security.yml",
        Path.home() / ".ar-security" / "config.yaml",
        Path(__file__).parent.parent / "config" / "default-config.yaml",
    ]

    config_file = None
    for path in search_paths:
        if path and path.exists():
            config_file = path
            break

    if config_file is None:
        # Return default config
        return Config()

    # Load YAML
    with open(config_file) as f:
        data = yaml.safe_load(f) or {}

    # Validate against schema
    schema = _load_schema()
    if schema:
        jsonschema.validate(instance=data, schema=schema)

    return _dict_to_config(data)


# Singleton config instance
_config_instance: Optional[Config] = None


def get_config() -> Config:
    """Get the global config instance, loading if necessary."""
    global _config_instance
    if _config_instance is None:
        _config_instance = load_config()
    return _config_instance


def reload_config(config_path: Optional[str] = None) -> Config:
    """Reload the global config instance."""
    global _config_instance
    _config_instance = load_config(config_path)
    return _config_instance
