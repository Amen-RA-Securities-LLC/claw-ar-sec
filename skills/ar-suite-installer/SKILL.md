# AR Suite Installer

Main installer and configuration wizard for AR Security Suite.

## Overview

AR Suite Installer provides easy installation, configuration, and management of the complete AR Security Suite. It handles dependency checks, configuration setup, and component activation.

## Usage

### Installation

```
/ar-security install

Installing AR Security Suite...
================================

Checking dependencies...
  [OK] Python 3.10+
  [OK] SQLite
  [OK] Required packages
  [--] Docker (optional, for sandboxing)

Creating configuration...
  [OK] ~/.ar-security/ created
  [OK] Default config written

Initializing components...
  [OK] AR Prompt Guard
  [OK] AR Behavior Monitor
  [OK] AR Sandbox
  [OK] AR Audit

Setting up hooks...
  [OK] Hooks registered

Installation complete!

Run '/ar-security status' to verify installation.
```

### Status

```
/ar-security status

AR Security Suite v1.0.0
========================

Components:
  AR Prompt Guard:    ACTIVE (monitor mode)
  AR Behavior Monitor: ACTIVE (monitor mode)
  AR Sandbox:         ACTIVE (level 1 default)
  AR Audit:           ACTIVE (sqlite, 7 day retention)

Statistics (last 24h):
  Prompts analyzed:   234
  Injections detected: 3
  Anomalies detected: 1
  Events logged:      567

Configuration: ~/.ar-security/config.yaml
Audit database: ~/.ar-security/audit.db (2.3 MB)
```

### Configuration

```
/ar-security configure

AR Security Configuration Wizard
================================

1. Prompt Injection Detection
   Current mode: monitor
   Options: [m]onitor, [w]arn, [b]lock
   > w

2. Behavioral Analysis
   Current mode: monitor
   Options: [m]onitor, [w]arn, [b]lock
   > w

3. Default Sandbox Level
   Current: 1 (Monitored)
   Options: 0-4 (Full Trust to Air-Gapped)
   > 1

4. Audit Retention
   Current: 7 days
   Enter days (1-365):
   > 30

5. SIEM Integration (Enterprise)
   Enable SIEM? [y/N]
   > n

Configuration saved to ~/.ar-security/config.yaml
```

### Uninstall

```
/ar-security uninstall

Uninstalling AR Security Suite...
=================================

Remove audit data? [y/N]: n

  [OK] Hooks removed
  [OK] Config preserved (use --purge to remove)
  [OK] Audit data preserved

Uninstallation complete.
```

## Commands

| Command | Description |
|---------|-------------|
| `/ar-security install` | Install and configure suite |
| `/ar-security status` | Show component status |
| `/ar-security configure` | Run configuration wizard |
| `/ar-security update` | Update patterns and signatures |
| `/ar-security test` | Run security tests |
| `/ar-security uninstall` | Remove suite |

## Component Commands

Each component has its own commands:

### Prompt Guard

```
/ar-prompt-guard status
/ar-prompt-guard test
/ar-prompt-guard whitelist
/ar-prompt-guard stats
```

### Behavior Monitor

```
/ar-behavior-monitor status
/ar-behavior-monitor baseline
/ar-behavior-monitor alerts
/ar-behavior-monitor stats
```

### Sandbox

```
/ar-sandbox status
/ar-sandbox assess <skill>
/ar-sandbox levels
/ar-sandbox trusted
```

### Audit

```
/ar-audit status
/ar-audit events
/ar-audit search <query>
/ar-audit export <format>
/ar-audit stats
```

## Installation Options

### Individual Installation

```
/ar-security install --components prompt-guard,audit
```

Install only specific components.

### Enterprise Installation

```
/ar-security install --enterprise
```

Enables enterprise features:
- ML-based classifier
- Org-wide baselines
- All sandbox levels
- Unlimited audit retention
- Real-time SIEM streaming
- Compliance reports

### Silent Installation

```
/ar-security install --silent --mode warn
```

Install with defaults, no prompts.

## Dependencies

**Required:**
- Python 3.10+
- pyyaml >= 6.0
- jsonschema >= 4.0
- regex >= 2023.0
- aiosqlite >= 0.19 (async audit)
- structlog >= 24.0 (logging)

**Optional:**
- aiohttp >= 3.9 (SIEM streaming)
- docker >= 7.0 (container sandboxing)

## Configuration File

Default location: `~/.ar-security/config.yaml`

See `config/default-config.yaml` for all options.

## Verification

After installation, run verification:

```
/ar-security test

Running AR Security Tests...
============================

Prompt Injection Detection:
  [OK] Direct injection patterns
  [OK] Jailbreak signatures
  [OK] System extraction patterns
  [OK] Obfuscation detection

Behavioral Analysis:
  [OK] Sensitive path detection
  [OK] Dangerous command detection
  [OK] Exfiltration pattern detection
  [OK] Sequence detection

Sandbox:
  [OK] Trust assessment
  [OK] File access control
  [OK] Network access control
  [--] Container sandbox (Docker not available)

Audit:
  [OK] Event logging
  [OK] Event retrieval
  [OK] Cleanup
  [OK] Export

All core tests passed!
```

## Updating

```
/ar-security update

Checking for updates...

Pattern updates:
  injection-patterns.json: Updated (v1.0.0 -> v1.0.1)
  jailbreak-signatures.json: Up to date

Baseline updates:
  default-baseline.json: Up to date

Updates applied successfully.
```

## Troubleshooting

### Hooks not triggering

```
/ar-security diagnose hooks

Hook Diagnostics
================
UserPromptSubmit: OK
PreToolUse: OK
PostToolUse: OK

All hooks registered correctly.
```

### Permission errors

```
/ar-security diagnose permissions

Permission Diagnostics
======================
~/.ar-security/: rwx (OK)
~/.ar-security/audit.db: rw- (OK)
~/.ar-security/config.yaml: rw- (OK)

All permissions correct.
```

### Reset configuration

```
/ar-security reset --config

Resetting configuration to defaults...
[OK] Config reset to defaults
```
