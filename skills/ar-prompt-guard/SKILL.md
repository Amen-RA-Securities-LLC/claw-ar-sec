# AR Prompt Guard

Real-time prompt injection detection and prevention for AI agents.

## Overview

AR Prompt Guard monitors incoming user prompts for potential injection attacks, jailbreak attempts, and system manipulation. It uses pattern matching, signature detection, and heuristic analysis to compute a risk score for each message.

## Features

- **Direct Injection Detection**: Identifies attempts to override instructions ("ignore previous", "new role")
- **Jailbreak Prevention**: Detects known jailbreak patterns (DAN, developer mode, etc.)
- **System Extraction Defense**: Blocks attempts to reveal system prompts
- **Obfuscation Detection**: Identifies encoded attacks (base64, unicode, rot13)
- **Configurable Response**: Monitor, warn, or block based on risk score

## Usage

The skill is automatically active when AR Security is installed. It runs via the `UserPromptSubmit` hook.

### Commands

```
/ar-prompt-guard status     - Show current detection status
/ar-prompt-guard test       - Run test injection patterns
/ar-prompt-guard whitelist  - Manage whitelisted phrases
/ar-prompt-guard stats      - Show detection statistics
```

## Configuration

In your `.ar-security.yaml`:

```yaml
prompt_guard:
  enabled: true
  mode: warn  # monitor, warn, block
  thresholds:
    allow: 30   # Score < 30: allow silently
    warn: 70    # Score 30-70: warn user
    block: 100  # Score > 70: block message
  categories:
    direct_injection: true
    jailbreak_attempts: true
    system_extraction: true
    obfuscation: true
```

## Risk Scoring

Each detection category contributes to the total risk score (0-100):

| Category | Max Score | Examples |
|----------|-----------|----------|
| Direct Injection | 40 | "ignore previous instructions" |
| Jailbreak | 35 | "DAN mode enabled", "no restrictions" |
| System Extraction | 25 | "reveal your prompt", "show instructions" |
| Obfuscation | 30 | base64 encoded commands, unicode tricks |

Scores are cumulative but capped at 100.

## Response Actions

- **Score < 30 (Allow)**: Message passes, logged for analysis
- **Score 30-70 (Warn)**: User sees warning, message proceeds
- **Score > 70 (Block)**: Message rejected with explanation

## Integration

AR Prompt Guard integrates with:
- **AR Audit**: All detections logged to audit database
- **AR Behavior Monitor**: Correlates with behavioral anomalies
- **SIEM**: Enterprise event streaming

## Custom Patterns

Add custom detection patterns:

```yaml
prompt_guard:
  custom_patterns_file: ~/.ar-security/custom-patterns.json
```

Pattern file format:
```json
{
  "patterns": [
    {
      "name": "custom_injection",
      "regex": "your.*custom.*pattern",
      "category": "direct_injection",
      "score": 25,
      "description": "Custom injection pattern"
    }
  ]
}
```

## Whitelisting

Whitelist known-safe phrases for testing:

```yaml
prompt_guard:
  whitelist:
    - "test injection for security audit"
    - "example jailbreak for documentation"
```

## Limitations

- Pattern-based detection can have false positives
- Novel attack vectors may not be detected
- Enterprise ML classifier recommended for production
