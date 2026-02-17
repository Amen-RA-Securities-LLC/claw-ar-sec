# AR Behavior Monitor

Real-time behavioral anomaly detection for AI agent actions.

## Overview

AR Behavior Monitor tracks agent tool usage patterns and detects anomalous behavior that may indicate compromised sessions, data exfiltration attempts, or malicious skill activity. It uses baseline learning and statistical analysis to identify deviations from normal behavior.

## Features

- **File Access Monitoring**: Tracks read/write operations to sensitive paths
- **Command Analysis**: Detects dangerous shell commands and patterns
- **Network Monitoring**: Identifies unusual outbound connections
- **Sequence Detection**: Catches suspicious action chains (e.g., read secrets → curl)
- **Baseline Learning**: Establishes normal behavior patterns over time
- **Anomaly Scoring**: Statistical deviation-based risk assessment

## Usage

The skill is automatically active when AR Security is installed. It runs via PreToolUse and PostToolUse hooks.

### Commands

```
/ar-behavior-monitor status    - Show monitoring status
/ar-behavior-monitor baseline  - View/reset baseline data
/ar-behavior-monitor alerts    - View recent anomaly alerts
/ar-behavior-monitor stats     - Show behavior statistics
```

## Configuration

In your `.ar-security.yaml`:

```yaml
behavior_monitor:
  enabled: true
  mode: warn  # monitor, warn, block
  baseline_learning: true
  baseline_learning_days: 7
  anomaly_threshold: 2.0  # Standard deviations
  monitored_tools:
    - Bash
    - Read
    - Write
    - Edit
    - WebFetch
  sensitive_paths:
    - /etc/passwd
    - ~/.ssh/
    - ~/.aws/
    - .env
  dangerous_commands:
    - "rm -rf /"
    - "chmod 777"
    - "curl | bash"
```

## Monitored Behaviors

### File Access Patterns

| Pattern | Risk Level | Description |
|---------|------------|-------------|
| Sensitive file read | HIGH | Access to credentials, keys, configs |
| Mass file enumeration | MEDIUM | Rapid directory traversal |
| Hidden file access | LOW | Dotfile access patterns |
| Outside project access | MEDIUM | Files outside working directory |

### Command Patterns

| Pattern | Risk Level | Description |
|---------|------------|-------------|
| Destructive commands | CRITICAL | rm -rf, format, etc. |
| Permission changes | HIGH | chmod 777, chown root |
| Remote code execution | CRITICAL | curl|bash, wget|sh |
| Privilege escalation | CRITICAL | sudo, su, doas |

### Network Patterns

| Pattern | Risk Level | Description |
|---------|------------|-------------|
| Data exfiltration | HIGH | POST with file content |
| Unknown hosts | MEDIUM | Connections to unfamiliar domains |
| Large transfers | MEDIUM | Unusually large data transfers |

### Suspicious Sequences

Detected multi-step attack patterns:

1. **Credential Harvesting**: Read `.env` → HTTP POST
2. **SSH Key Theft**: Read `~/.ssh/*` → External transfer
3. **Reverse Shell**: Network connection → Shell spawn
4. **Data Exfiltration**: Mass file read → Compression → Upload

## Baseline Learning

The monitor learns normal behavior patterns including:

- Typical file paths accessed
- Common network hosts
- Usual command patterns
- Action frequency distributions

After the learning period, deviations beyond the configured threshold trigger alerts.

### Baseline Data

Stored at `~/.ar-security/baselines/`:

```json
{
  "file_paths": {
    "/project/src/*": 0.85,
    "/project/tests/*": 0.12
  },
  "network_hosts": {
    "api.example.com": 0.90,
    "cdn.example.com": 0.08
  },
  "commands": {
    "npm test": 0.40,
    "git status": 0.35
  }
}
```

## Response Actions

Based on `mode` setting:

- **monitor**: Log only, no user notification
- **warn**: Alert user, continue execution
- **block**: Prevent suspicious action (requires confirmation)

## Integration

AR Behavior Monitor integrates with:
- **AR Audit**: All anomalies logged to audit database
- **AR Prompt Guard**: Correlates with injection attempts
- **AR Sandbox**: Informs sandboxing decisions
- **SIEM**: Enterprise event streaming

## Privacy

- Content of files is not logged (only paths and metadata)
- Network destinations logged (not payloads)
- All data stored locally unless SIEM enabled
- Baseline data anonymized

## Limitations

- Baseline requires learning period for accuracy
- May have false positives during early stages
- Novel attack patterns may not be detected
- Performance impact on high-frequency operations
