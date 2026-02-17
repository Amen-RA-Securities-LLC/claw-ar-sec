# AR Audit

Comprehensive audit logging and SIEM integration for AI agent security.

## Overview

AR Audit provides complete visibility into AI agent activities with local audit storage, enterprise SIEM integration, and compliance reporting. All security events from AR Security components are centrally logged and available for analysis.

## Features

- **Event Logging**: All security events captured with full context
- **Local Storage**: SQLite database with configurable retention
- **SIEM Integration**: Real-time streaming to enterprise systems
- **Event Correlation**: Link related events across sessions
- **Compliance Reports**: SOC2, HIPAA, GDPR reporting (Enterprise)
- **Export Functions**: JSON, CSV, and SIEM-native formats

## Usage

### Commands

```
/ar-audit status           - Show audit system status
/ar-audit events           - View recent security events
/ar-audit search <query>   - Search audit logs
/ar-audit export <format>  - Export audit data
/ar-audit stats            - Show audit statistics
/ar-audit compliance       - Generate compliance report (Enterprise)
```

### Viewing Events

```
/ar-audit events --severity high --since 24h

Recent Security Events (Last 24h, High Severity)
================================================
[2025-01-15 14:32:01] INJECTION_BLOCKED (HIGH)
  Source: ar-prompt-guard
  Score: 85
  Session: abc123

[2025-01-15 10:15:43] ANOMALY_DETECTED (HIGH)
  Source: ar-behavior-monitor
  Type: suspicious_sequence
  Session: def456
```

## Event Types

| Event Type | Description | Severity Range |
|------------|-------------|----------------|
| INJECTION_DETECTED | Prompt injection detected | LOW-HIGH |
| INJECTION_BLOCKED | Prompt injection blocked | MEDIUM-CRITICAL |
| ANOMALY_DETECTED | Behavioral anomaly found | LOW-HIGH |
| ANOMALY_BLOCKED | Action blocked due to anomaly | MEDIUM-CRITICAL |
| SANDBOX_CREATED | Skill sandboxed | INFO |
| SANDBOX_VIOLATION | Sandbox boundary violated | HIGH-CRITICAL |
| POLICY_VIOLATION | Security policy violated | MEDIUM-CRITICAL |
| SESSION_START | Agent session started | INFO |
| SESSION_END | Agent session ended | INFO |

## Configuration

In your `.ar-security.yaml`:

```yaml
audit:
  enabled: true
  storage:
    type: sqlite        # sqlite, postgresql
    path: ~/.ar-security/audit.db
    retention_days: 7   # 7 for individual, unlimited for enterprise
  events:
    - INJECTION_DETECTED
    - INJECTION_BLOCKED
    - ANOMALY_DETECTED
    - ANOMALY_BLOCKED
    - SANDBOX_CREATED
    - SANDBOX_VIOLATION
    - POLICY_VIOLATION
    - SESSION_START
    - SESSION_END
  include_content: false  # Privacy: don't log message content
  compression: true
```

## Local Storage

Events are stored in SQLite at `~/.ar-security/audit.db`.

### Schema

```sql
CREATE TABLE security_events (
  id INTEGER PRIMARY KEY,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity INTEGER NOT NULL,
  source TEXT NOT NULL,
  details JSON NOT NULL,
  session_id TEXT,
  checksum TEXT NOT NULL
);
```

### Integrity Verification

Events include SHA-256 checksums:
```
/ar-audit verify

Verifying audit log integrity...
Total events: 1,234
Verified: 1,234
Corrupted: 0
Status: INTACT
```

## SIEM Integration

### Supported Systems

| SIEM | Adapter | Format | Protocol |
|------|---------|--------|----------|
| Splunk | `splunk` | HEC JSON | HTTPS |
| Microsoft Sentinel | `sentinel` | CEF | HTTPS |
| Elastic Security | `elastic` | ECS JSON | HTTPS |
| Generic | `syslog` | RFC 5424 | UDP/TCP |

### Configuration

```yaml
siem:
  enabled: true
  adapter: splunk
  endpoint: https://splunk.example.com:8088
  format: json
  batch_size: 100
  flush_interval: 30
  tls:
    enabled: true
    verify: true
    cert_path: /path/to/cert.pem
  auth:
    type: token
    token_env: AR_SIEM_TOKEN  # Token from environment
  retry:
    max_attempts: 3
    backoff_seconds: 5
```

### Event Format (CEF)

```
CEF:0|AR Security|AR Audit|1.0|INJECTION_BLOCKED|Prompt Injection Blocked|8|
  src=user_session dst=ar-prompt-guard msg=Direct injection attempt blocked
  cs1=session_abc123 cs1Label=SessionID
  cn1=85 cn1Label=RiskScore
```

### Event Format (JSON)

```json
{
  "timestamp": "2025-01-15T14:32:01Z",
  "event_type": "INJECTION_BLOCKED",
  "severity": 4,
  "source": "ar-prompt-guard",
  "details": {
    "score": 85,
    "risk_level": "block",
    "categories": {"direct_injection": 40, "jailbreak_attempts": 35}
  },
  "session_id": "abc123",
  "checksum": "a7f3b2c1"
}
```

## Export Functions

### JSON Export

```bash
/ar-audit export json --output audit-export.json --since 7d
```

### CSV Export

```bash
/ar-audit export csv --output audit-export.csv --severity high
```

### SIEM Batch Export

```bash
/ar-audit export siem --format cef --output batch.cef --since 24h
```

## Retention & Cleanup

### Individual License
- Default retention: 7 days
- Manual export available
- Automatic cleanup daily

### Enterprise License
- Unlimited retention
- Automatic archival
- Compliance hold support

### Manual Cleanup

```
/ar-audit cleanup --older-than 30d

Cleaning up events older than 30 days...
Removed: 5,432 events
Remaining: 12,345 events
```

## Statistics

```
/ar-audit stats

AR Audit Statistics
==================
Total Events: 15,789
Events (24h): 234
Events (7d): 1,567

By Severity:
  INFO: 12,345
  LOW: 2,100
  MEDIUM: 890
  HIGH: 432
  CRITICAL: 22

By Type:
  SESSION_START: 5,000
  INJECTION_DETECTED: 567
  ANOMALY_DETECTED: 234
  ...

Database Size: 45.2 MB
```

## Compliance Reporting (Enterprise)

### SOC2 Report

```
/ar-audit compliance soc2 --period Q4-2024

Generating SOC2 compliance report...

SOC2 Security Event Summary - Q4 2024
=====================================
Total Security Events: 45,678
Critical Events: 12
High Severity Events: 234
Incidents Blocked: 198
Mean Time to Detection: 0.3s
```

### HIPAA Report

```
/ar-audit compliance hipaa --period 2024

PHI Access Audit - 2024
========================
Total Sessions: 12,345
PHI-related Actions: 567
Anomalies Detected: 23
Unauthorized Access Attempts: 0
```

## Integration

AR Audit receives events from:
- **AR Prompt Guard**: Injection detection events
- **AR Behavior Monitor**: Anomaly detection events
- **AR Sandbox**: Sandbox events
- **All Hooks**: Session lifecycle events

## Privacy Considerations

- Message content not logged by default
- IP addresses not captured
- Session IDs are rotated
- Data encrypted at rest (Enterprise)
- GDPR right to erasure supported (Enterprise)
