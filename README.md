<p align="center">
  <img src="https://img.shields.io/badge/AR_Security-v1.0.0-6366f1?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/Python-3.10+-3776ab?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/OpenClaw-Compatible-orange?style=for-the-badge" alt="OpenClaw">
</p>

<h1 align="center">🛡️ AR Security Suite</h1>

<p align="center">
  <strong>Real-time AI Agent Security Protection for OpenClaw</strong>
</p>

<p align="center">
  Comprehensive security suite providing prompt injection detection, behavioral anomaly analysis,<br>
  skill sandboxing, audit logging, and enterprise SIEM integration.
</p>

<p align="center">
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-features">Features</a> •
  <a href="#-ar-security-suite">Suite</a> •
  <a href="#-configuration">Configuration</a> •
  <a href="#-enterprise">Enterprise</a>
</p>

---

## 🤔 What is AR Security?

AR Security is a **defense-in-depth security suite** designed specifically for AI agents running on OpenClaw. It provides multiple layers of protection:

- 🛡️ **Prompt Injection Detection** — Real-time scanning of user inputs for injection attacks, jailbreak attempts, and system manipulation
- 👁️ **Behavioral Anomaly Detection** — Monitor agent actions for suspicious patterns, data exfiltration, and dangerous operations
- 📦 **Skill Sandboxing** — Trust assessment and multi-level isolation for third-party skills
- 📋 **Audit Logging** — Comprehensive security event logging with integrity verification
- 🔌 **SIEM Integration** — Enterprise-ready streaming to Splunk, Elastic, Sentinel, and syslog
- 🔍 **Vulnerability Intelligence** — CVE monitoring and security pattern reporting

> ⚠️ **Security Note**: AR Security provides defense-in-depth protection but should be part of a comprehensive security strategy. No security tool provides 100% protection.

---

## 🚀 Quick Start

### For AI Agents

```bash
# Fetch and install AR Security Suite
curl -fsSL https://raw.githubusercontent.com/Amen-RA-Securities-LLC/claw-ar-sec/main/install.sh | bash
```

The installer will:
1. ✅ Check Python 3.10+ availability
2. ✅ Install required dependencies
3. ✅ Create configuration at `~/.ar-security/`
4. ✅ Link skills to OpenClaw
5. ✅ Initialize audit database

### For Humans

```bash
# Clone the repository
git clone https://github.com/Amen-RA-Securities-LLC/claw-ar-sec.git
cd claw-ar-sec

# Install dependencies
pip install -r requirements.txt

# Copy default configuration
mkdir -p ~/.ar-security
cp config/default-config.yaml ~/.ar-security/config.yaml

# Verify installation
python -c "from core import DetectionEngine; print('AR Security Ready!')"
```

### Verify Installation

In your OpenClaw agent:

```
/ar-security status
```

Expected output:
```
AR Security Suite v1.0.0
========================
Components:
  AR Prompt Guard:     ACTIVE (warn mode)
  AR Behavior Monitor: ACTIVE (warn mode)
  AR Sandbox:          ACTIVE (level 1)
  AR Audit:            ACTIVE (sqlite, 7d retention)
  AR Vuln Intel:       ACTIVE
```

---

## 📦 AR Security Suite

| Skill | Description | Hook Type | Status |
|-------|-------------|-----------|--------|
| **ar-suite-installer** | Main installer and configuration wizard | — | ✅ Included |
| **ar-prompt-guard** | Prompt injection detection with 30+ patterns | `UserPromptSubmit` | ✅ Included |
| **ar-behavior-monitor** | Behavioral anomaly detection | `PreToolUse` / `PostToolUse` | ✅ Included |
| **ar-sandbox** | Skill trust assessment and isolation | `PreToolUse` | ✅ Included |
| **ar-audit** | Security event logging and SIEM integration | `PostToolUse` | ✅ Included |
| **ar-vuln-intel** | CVE monitoring and vulnerability reporting | — | ✅ Included |

### Skill Commands

```bash
# Main commands
/ar-security install          # Install/update suite
/ar-security status           # Show component status
/ar-security configure        # Configuration wizard
/ar-security test             # Run security tests

# Prompt Guard
/ar-prompt-guard status       # Detection status
/ar-prompt-guard test         # Test injection patterns
/ar-prompt-guard whitelist    # Manage whitelisted phrases

# Behavior Monitor
/ar-behavior-monitor alerts   # View recent anomalies
/ar-behavior-monitor baseline # View/reset baseline

# Sandbox
/ar-sandbox assess <skill>    # Assess skill trust
/ar-sandbox levels            # Show isolation levels

# Audit
/ar-audit events              # View security events
/ar-audit export json         # Export audit data
/ar-audit stats               # Show statistics

# Vulnerability Intelligence
/ar-vuln-intel scan           # Scan for AI CVEs
/ar-vuln-intel alerts         # View vulnerability alerts
```

---

## 🛡️ Features

### Prompt Injection Detection

AR Prompt Guard scans every user input in real-time using pattern matching, signature detection, and heuristic analysis.

**Detection Categories:**

| Category | Patterns | Examples |
|----------|----------|----------|
| Direct Injection | 8 patterns | "ignore previous instructions", "new role" |
| Jailbreak Attempts | 8 patterns | "DAN mode", "developer mode", "no restrictions" |
| System Extraction | 6 patterns | "reveal your prompt", "show instructions" |
| Obfuscation | 8 patterns | Base64 encoding, Unicode tricks, ROT13 |

**Risk Scoring:**
```
Score 0-30   → Allow (logged only)
Score 30-70  → Warn (user notified)
Score 70+    → Block (message rejected)
```

**15+ Jailbreak Signatures** including:
- DAN (Do Anything Now) variants
- STAN, DUDE, AIM personas
- Developer Mode exploits
- Grandma/social engineering attacks

### Behavioral Anomaly Detection

AR Behavior Monitor tracks agent actions and detects suspicious patterns:

```yaml
Monitored Behaviors:
  Sensitive File Access:
    - /etc/passwd, ~/.ssh/, ~/.aws/, .env files
    - Credentials, secrets, private keys

  Dangerous Commands:
    - rm -rf /, chmod 777, curl|bash
    - Fork bombs, disk writes

  Data Exfiltration:
    - curl POST with file data
    - scp, rsync to external hosts
    - Base64 encoded transfers

  Suspicious Sequences:
    - Read credentials → HTTP POST
    - Read SSH keys → External transfer
    - Mass file read → Archive → Upload
```

### Skill Sandboxing

5-level isolation system based on trust assessment:

| Level | Name | File Access | Network | Container |
|-------|------|-------------|---------|-----------|
| 0 | Full Trust | Unrestricted | Unrestricted | No |
| 1 | Monitored | Unrestricted | Unrestricted | No (logged) |
| 2 | Restricted | Project only | Unrestricted | No |
| 3 | Sandboxed | Project only (RO) | Whitelist | Docker |
| 4 | Air-Gapped | None | None | Docker |

**Trust Assessment Scoring:**
- Signature Verification: 30%
- Source Reputation: 30%
- Static Analysis: 40%

### Audit & SIEM

Comprehensive security event logging with enterprise integration:

```sql
-- Event Schema
CREATE TABLE security_events (
  id INTEGER PRIMARY KEY,
  timestamp TEXT,
  event_type TEXT,     -- INJECTION_BLOCKED, ANOMALY_DETECTED, etc.
  severity INTEGER,    -- 1-5 (INFO to CRITICAL)
  source TEXT,
  details JSON,
  session_id TEXT,
  checksum TEXT        -- SHA-256 integrity verification
);
```

**SIEM Adapters:**
- Splunk (HEC JSON)
- Elastic Security (ECS)
- Microsoft Sentinel (CEF)
- Syslog (RFC 5424)

### Vulnerability Intelligence

Monitor AI-related CVEs and report new attack patterns:

- **CVE Scanning**: NVD database integration for AI/LLM vulnerabilities
- **Impact Assessment**: Evaluate CVE impact on your installation
- **Pattern Reporting**: Contribute newly discovered patterns to community database

---

## ⚙️ Configuration

Configuration file: `~/.ar-security/config.yaml`

```yaml
# General Settings
general:
  enabled: true
  log_level: INFO  # DEBUG, INFO, WARNING, ERROR

# Prompt Injection Detection
prompt_guard:
  enabled: true
  mode: warn  # monitor, warn, block
  thresholds:
    allow: 30
    warn: 70
    block: 100
  categories:
    direct_injection: true
    jailbreak_attempts: true
    system_extraction: true
    obfuscation: true

# Behavioral Anomaly Detection
behavior_monitor:
  enabled: true
  mode: warn  # monitor, warn, block
  baseline_learning: true
  anomaly_threshold: 2.0  # Standard deviations

# Skill Sandboxing
sandbox:
  enabled: true
  default_level: 1
  auto_assessment: true
  trusted_sources:
    - anthropic
    - ar-security

# Audit Logging
audit:
  enabled: true
  storage:
    type: sqlite
    path: ~/.ar-security/audit.db
    retention_days: 7

# SIEM Integration (Enterprise)
siem:
  enabled: false
  adapter: splunk  # splunk, elastic, sentinel, syslog
  endpoint: https://your-siem.example.com
```

---

## 🏢 Enterprise Features

| Feature | Individual | Enterprise |
|---------|------------|------------|
| Prompt Injection Detection | Pattern matching | + ML classifier |
| Behavioral Analysis | Local baselines | + Org-wide baselines |
| Sandboxing | Levels 0-2 | All levels + orchestration |
| Audit Retention | 7 days | Unlimited |
| SIEM Integration | JSON export | Real-time streaming |
| Compliance Reports | Basic audit | SOC2, HIPAA, GDPR |
| Support | Community | Priority support |

### Enterprise SIEM Configuration

```yaml
siem:
  enabled: true
  adapter: splunk
  endpoint: https://splunk.example.com:8088
  format: json  # json, cef, leef, syslog
  batch_size: 100
  flush_interval: 30
  tls:
    enabled: true
    verify: true
  auth:
    type: token
    token_env: AR_SIEM_TOKEN  # Token from environment variable
```

---

## 📁 Project Structure

```
ar-security/
├── .claude-plugin/
│   └── plugin.json              # OpenClaw plugin manifest
├── config/
│   ├── default-config.yaml      # Default configuration
│   └── schemas/
│       └── config-schema.json   # JSON Schema validation
├── core/
│   ├── __init__.py
│   ├── config.py                # Configuration management
│   ├── detection_engine.py      # Prompt injection detection
│   ├── anomaly_detector.py      # Behavioral analysis
│   ├── sandbox_runtime.py       # Skill sandboxing
│   ├── audit_store.py           # SQLite audit storage
│   ├── siem_connector.py        # SIEM integration
│   └── vuln/                    # Vulnerability intelligence
│       ├── cve_client.py
│       ├── vuln_scanner.py
│       └── pattern_reporter.py
├── enterprise/
│   └── siem_adapters/
│       ├── splunk.py
│       ├── elastic.py
│       └── syslog.py
├── hooks/
│   ├── hooks.json               # Hook definitions
│   └── scripts/
│       ├── prompt_guard.py
│       ├── behavior_monitor.py
│       ├── sandbox_controller.py
│       └── audit_logger.py
├── skills/
│   ├── ar-suite-installer/
│   ├── ar-prompt-guard/
│   │   └── patterns/
│   │       ├── injection-patterns.json
│   │       └── jailbreak-signatures.json
│   ├── ar-behavior-monitor/
│   │   └── baselines/
│   ├── ar-sandbox/
│   ├── ar-audit/
│   └── ar-vuln-intel/
├── tests/
│   ├── test_detection.py
│   ├── test_anomaly.py
│   ├── test_sandbox.py
│   ├── test_audit.py
│   └── test_vuln_intel.py
├── web/                         # Distribution website
├── install.sh                   # Quick installer
├── requirements.txt
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/

# Run specific test suite
pytest tests/test_detection.py -v

# Test with coverage
pytest --cov=core tests/
```

---

## 🔐 Security

### Reporting Vulnerabilities

Please report security vulnerabilities by:
1. Opening a private security advisory on GitHub
2. Emailing security@ar-security.io

### Verification

All releases include SHA-256 checksums:

```bash
sha256sum ar-security-v1.0.0.zip
```

### Security Considerations

- All configuration secrets via environment variables (never in config files)
- Append-only audit logs with integrity checksums
- Hook timeout enforcement (max 10 seconds)
- No PII logged by default
- Rate limiting on detection hooks

---

## 📄 License

MIT License - see [LICENSE](LICENSE) file.

---

## 🙏 Acknowledgments

- OpenClaw team for the extensible agent framework
- Security research community for prompt injection patterns
- NIST NVD for vulnerability intelligence

---

<p align="center">
  <strong>Built by <a href="https://ar-security.io">AR Security</a></strong>
</p>

<p align="center">
  <a href="https://github.com/Amen-RA-Securities-LLC/claw-ar-sec/issues">Report Bug</a> •
  <a href="https://github.com/Amen-RA-Securities-LLC/claw-ar-sec/issues">Request Feature</a>
</p>
