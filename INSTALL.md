# AR Security Suite - Installation Guide

## Quick Install

### One-Line Installation

```bash
curl -fsSL https://raw.githubusercontent.com/Amen-RA-Securities-LLC/claw-ar-sec/main/install.sh | bash
```

### Manual Installation

1. **Download the latest release:**

```bash
# Clone the repository
git clone https://github.com/Amen-RA-Securities-LLC/claw-ar-sec.git

# Or download ZIP
curl -LO https://github.com/Amen-RA-Securities-LLC/claw-ar-sec/archive/main.zip
unzip main.zip
```

2. **Install dependencies:**

```bash
cd ar-security
pip install -r requirements.txt
```

3. **Set up configuration:**

```bash
mkdir -p ~/.ar-security
cp config/default-config.yaml ~/.ar-security/config.yaml
```

4. **Link skills to OpenClaw:**

```bash
# Create skills directory if it doesn't exist
mkdir -p ~/.claude/skills

# Link AR Security skills
ln -s $(pwd)/skills/ar-suite-installer ~/.claude/skills/
ln -s $(pwd)/skills/ar-prompt-guard ~/.claude/skills/
ln -s $(pwd)/skills/ar-behavior-monitor ~/.claude/skills/
ln -s $(pwd)/skills/ar-sandbox ~/.claude/skills/
ln -s $(pwd)/skills/ar-audit ~/.claude/skills/
ln -s $(pwd)/skills/ar-vuln-intel ~/.claude/skills/
```

5. **Set environment variable:**

Add to your `~/.bashrc` or `~/.zshrc`:

```bash
export AR_SECURITY_ROOT="$HOME/.ar-security"
```

## pip Installation

```bash
pip install ar-security

# With enterprise features
pip install ar-security[enterprise]
```

## Docker Installation

```bash
docker pull arsecurity/ar-security:latest

docker run -v ~/.ar-security:/config \
           -v ~/.claude/skills:/skills \
           arsecurity/ar-security:latest install
```

## Verification

After installation, verify in OpenClaw:

```
/ar-security status
```

Expected output:
```
AR Security Suite v1.0.0
========================
Components:
  AR Prompt Guard:     ACTIVE
  AR Behavior Monitor: ACTIVE
  AR Sandbox:          ACTIVE
  AR Audit:            ACTIVE
  AR Vuln Intel:       ACTIVE
```

## Configuration

Edit `~/.ar-security/config.yaml` to customize:

```yaml
general:
  enabled: true
  log_level: INFO

prompt_guard:
  enabled: true
  mode: warn  # monitor, warn, block

behavior_monitor:
  enabled: true
  mode: warn

sandbox:
  enabled: true
  default_level: 1

audit:
  enabled: true
  storage:
    retention_days: 30
```

## Updating

```bash
# Via install script
curl -fsSL https://raw.githubusercontent.com/Amen-RA-Securities-LLC/claw-ar-sec/main/install.sh | bash

# Via pip
pip install --upgrade ar-security

# Via git
cd ar-security && git pull
```

## Uninstallation

```bash
# Remove skills
rm -rf ~/.claude/skills/ar-*

# Remove configuration (optional - keeps audit data)
rm -rf ~/.ar-security

# Remove pip package
pip uninstall ar-security
```

## Troubleshooting

### Skills not loading

1. Check skill symlinks exist:
```bash
ls -la ~/.claude/skills/ar-*
```

2. Verify AR_SECURITY_ROOT is set:
```bash
echo $AR_SECURITY_ROOT
```

### Python version error

AR Security requires Python 3.10+. Check your version:
```bash
python3 --version
```

### Permission denied

```bash
chmod +x ~/.ar-security/hooks/scripts/*.py
```

## Support

- Documentation: https://docs.ar-security.io
- Issues: https://github.com/Amen-RA-Securities-LLC/claw-ar-sec/issues
- Email: support@ar-security.io
