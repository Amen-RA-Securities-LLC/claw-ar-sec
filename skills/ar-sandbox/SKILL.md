# AR Sandbox

Skill isolation and trust assessment for secure AI agent operation.

## Overview

AR Sandbox provides multi-level isolation for skills and plugins, ensuring untrusted or unknown code runs with appropriate restrictions. It assesses trust based on signatures, source reputation, and static analysis.

## Features

- **Trust Assessment**: Multi-factor trust scoring for skills
- **Isolation Levels**: 5-tier isolation from full trust to air-gapped
- **File Access Control**: Restrict file system access by level
- **Network Isolation**: Control outbound network access
- **Container Sandboxing**: Docker-based isolation for untrusted code
- **Runtime Monitoring**: Track sandboxed skill behavior

## Isolation Levels

| Level | Name | File Access | Network | Container |
|-------|------|-------------|---------|-----------|
| 0 | Full Trust | Unrestricted | Unrestricted | No |
| 1 | Monitored | Unrestricted | Unrestricted | No |
| 2 | Restricted | Project only | Unrestricted | No |
| 3 | Sandboxed | Project only | Limited | Yes |
| 4 | Air-Gapped | None | None | Yes |

## Usage

### Commands

```
/ar-sandbox status             - Show sandbox status
/ar-sandbox assess <skill>     - Assess skill trust level
/ar-sandbox levels             - Show isolation level details
/ar-sandbox trusted            - List trusted skills
/ar-sandbox history            - View sandboxing history
```

### Assessing a Skill

```
/ar-sandbox assess my-new-skill

Trust Assessment: my-new-skill
================================
Signature:      Not signed (0/30)
Source:         Unknown (0/30)
Static Analysis: Low risk (32/40)
--------------------------------
Total Score:    32/100
Recommended:    Level 2 (Restricted)
```

## Trust Assessment

Trust scores are calculated from three factors:

### 1. Signature Verification (30%)

- Valid signature from known key: 30 points
- Valid signature from unknown key: 15 points
- No signature: 0 points
- Invalid/tampered signature: -10 points

### 2. Source Reputation (30%)

- Anthropic official: 30 points
- AR Security verified: 25 points
- Popular registry (>1000 installs): 20 points
- Known registry: 10 points
- Unknown source: 0 points

### 3. Static Analysis (40%)

- No suspicious patterns: 40 points
- Minor concerns: 25-35 points
- Moderate concerns: 10-25 points
- Major concerns: 0-10 points
- Malicious patterns: -20 points

**Scanned for:**
- Shell command execution patterns
- Network communication
- File system access scope
- Credential/secret patterns
- Obfuscated code
- Known malicious signatures

## Configuration

In your `.ar-security.yaml`:

```yaml
sandbox:
  enabled: true
  default_level: 1
  auto_assessment: true
  trust_weights:
    signature: 0.30
    reputation: 0.30
    static_analysis: 0.40
  trusted_sources:
    - anthropic
    - ar-security
  container:
    image: ar-security/sandbox:latest
    memory_limit: 512m
    cpu_limit: "0.5"
    network: none
    timeout: 300
```

## Level Details

### Level 0: Full Trust

For signed, verified skills from trusted sources.
- Full file system access
- Full network access
- No additional monitoring
- Example: Official Anthropic skills

### Level 1: Monitored

For skills with good trust scores but not fully verified.
- Full file system access
- Full network access
- Enhanced audit logging
- All actions recorded

### Level 2: Restricted

For skills with moderate trust or unknown sources.
- File access limited to project directory
- Network access allowed
- Sensitive paths blocked
- Actions monitored and logged

### Level 3: Sandboxed

For low-trust skills requiring isolation.
- Runs in Docker container
- File access to mounted project only
- Network limited to whitelist
- Resource limits enforced
- Full action logging

### Level 4: Air-Gapped

For untrusted or suspicious skills requiring manual review.
- Runs in isolated Docker container
- No file system access
- No network access
- Requires manual approval for each action
- Full audit trail

## Container Sandbox

Level 3-4 sandboxing uses Docker containers:

```yaml
# Container configuration
container:
  image: ar-security/sandbox:latest
  memory_limit: 512m
  cpu_limit: "0.5"
  network: none
  timeout: 300
  volumes:
    - ${PROJECT_DIR}:/workspace:ro  # Level 3: read-only
    # Level 4: no volumes
```

### Requirements

- Docker installed and running
- User in docker group or sudo access
- `ar-security/sandbox` image pulled

### Custom Container

Build your own sandbox container:

```dockerfile
FROM python:3.11-slim
RUN pip install --no-cache-dir ar-security-sandbox
USER nobody
WORKDIR /workspace
ENTRYPOINT ["ar-sandbox-run"]
```

## Integration

AR Sandbox integrates with:
- **AR Behavior Monitor**: Informs trust decisions
- **AR Audit**: Logs all sandbox events
- **SIEM**: Enterprise sandbox event streaming

## Manual Trust Override

Override automatic trust assessment:

```yaml
sandbox:
  overrides:
    - skill: my-internal-skill
      level: 0
      reason: "Internal tool, manually verified"
    - skill: suspicious-skill
      level: 4
      reason: "Under investigation"
```

## Enterprise Features

- **Org-wide policies**: Centralized sandbox rules
- **Approval workflows**: Require approval for level changes
- **Container orchestration**: Kubernetes-based sandboxing
- **Trust delegation**: Org admin can verify skills

## Limitations

- Container sandboxing requires Docker
- Level 3-4 has performance overhead
- Some skills may not function in restricted levels
- Static analysis may have false positives
