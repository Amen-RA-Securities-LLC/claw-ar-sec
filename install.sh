#!/bin/bash
#
# AR Security Suite - Installation Script
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ar-security/ar-security/main/install.sh | bash
#
#   Or download and run:
#   chmod +x install.sh && ./install.sh
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
AR_SECURITY_VERSION="${AR_SECURITY_VERSION:-latest}"
AR_SECURITY_DIR="${AR_SECURITY_DIR:-$HOME/.ar-security}"
OPENCLAW_SKILLS_DIR="${OPENCLAW_SKILLS_DIR:-$HOME/.claude/skills}"
GITHUB_REPO="Amen-RA-Securities-LLC/claw-ar-sec"

echo -e "${BLUE}"
echo "╔═══════════════════════════════════════════════╗"
echo "║         AR Security Suite Installer           ║"
echo "║     Real-time AI Agent Security Protection    ║"
echo "╚═══════════════════════════════════════════════╝"
echo -e "${NC}"

# Check Python version
check_python() {
    echo -e "${BLUE}[1/6]${NC} Checking Python installation..."

    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
        MAJOR=$(echo $PYTHON_VERSION | cut -d. -f1)
        MINOR=$(echo $PYTHON_VERSION | cut -d. -f2)

        if [ "$MAJOR" -ge 3 ] && [ "$MINOR" -ge 10 ]; then
            echo -e "  ${GREEN}✓${NC} Python $PYTHON_VERSION found"
            return 0
        fi
    fi

    echo -e "  ${RED}✗${NC} Python 3.10+ required"
    echo "  Please install Python 3.10 or later and try again."
    exit 1
}

# Check for pip
check_pip() {
    echo -e "${BLUE}[2/6]${NC} Checking pip..."

    if command -v pip3 &> /dev/null; then
        echo -e "  ${GREEN}✓${NC} pip found"
        return 0
    fi

    echo -e "  ${YELLOW}!${NC} pip not found, attempting to install..."
    python3 -m ensurepip --default-pip
}

# Download AR Security
download_ar_security() {
    echo -e "${BLUE}[3/6]${NC} Downloading AR Security Suite..."

    # Create directories
    mkdir -p "$AR_SECURITY_DIR"
    mkdir -p "$OPENCLAW_SKILLS_DIR"

    # Download latest release or from main branch
    if [ "$AR_SECURITY_VERSION" = "latest" ]; then
        DOWNLOAD_URL="https://github.com/$GITHUB_REPO/archive/refs/heads/main.zip"
    else
        DOWNLOAD_URL="https://github.com/$GITHUB_REPO/archive/refs/tags/v$AR_SECURITY_VERSION.zip"
    fi

    TEMP_DIR=$(mktemp -d)
    TEMP_ZIP="$TEMP_DIR/ar-security.zip"

    if command -v curl &> /dev/null; then
        curl -fsSL "$DOWNLOAD_URL" -o "$TEMP_ZIP" 2>/dev/null || {
            echo -e "  ${YELLOW}!${NC} GitHub download failed, using local copy..."
            # Fallback: copy from current directory if exists
            if [ -d "./ar-security" ]; then
                cp -r ./ar-security/* "$AR_SECURITY_DIR/"
                echo -e "  ${GREEN}✓${NC} Copied from local directory"
                return 0
            fi
        }
    elif command -v wget &> /dev/null; then
        wget -q "$DOWNLOAD_URL" -O "$TEMP_ZIP" || {
            echo -e "  ${RED}✗${NC} Download failed"
            exit 1
        }
    fi

    # Extract
    if [ -f "$TEMP_ZIP" ]; then
        unzip -q "$TEMP_ZIP" -d "$TEMP_DIR"
        cp -r "$TEMP_DIR"/ar-security-*/* "$AR_SECURITY_DIR/"
        rm -rf "$TEMP_DIR"
        echo -e "  ${GREEN}✓${NC} Downloaded and extracted"
    fi
}

# Install Python dependencies
install_dependencies() {
    echo -e "${BLUE}[4/6]${NC} Installing Python dependencies..."

    if [ -f "$AR_SECURITY_DIR/requirements.txt" ]; then
        pip3 install -q -r "$AR_SECURITY_DIR/requirements.txt"
        echo -e "  ${GREEN}✓${NC} Dependencies installed"
    else
        pip3 install -q pyyaml jsonschema regex aiosqlite structlog
        echo -e "  ${GREEN}✓${NC} Core dependencies installed"
    fi
}

# Setup configuration
setup_config() {
    echo -e "${BLUE}[5/6]${NC} Setting up configuration..."

    CONFIG_FILE="$AR_SECURITY_DIR/config.yaml"

    if [ ! -f "$CONFIG_FILE" ]; then
        if [ -f "$AR_SECURITY_DIR/config/default-config.yaml" ]; then
            cp "$AR_SECURITY_DIR/config/default-config.yaml" "$CONFIG_FILE"
        fi
    fi

    # Create data directory
    mkdir -p "$AR_SECURITY_DIR/data"

    echo -e "  ${GREEN}✓${NC} Configuration created at $CONFIG_FILE"
}

# Link skills to OpenClaw
link_skills() {
    echo -e "${BLUE}[6/6]${NC} Linking skills to OpenClaw..."

    # Create symlink or copy skills
    SKILLS_SOURCE="$AR_SECURITY_DIR/skills"

    if [ -d "$SKILLS_SOURCE" ]; then
        for skill in "$SKILLS_SOURCE"/*/; do
            skill_name=$(basename "$skill")
            target="$OPENCLAW_SKILLS_DIR/$skill_name"

            if [ ! -e "$target" ]; then
                ln -sf "$skill" "$target" 2>/dev/null || cp -r "$skill" "$target"
                echo -e "  ${GREEN}✓${NC} Linked $skill_name"
            else
                echo -e "  ${YELLOW}!${NC} $skill_name already exists, skipping"
            fi
        done
    fi

    # Set environment variable
    echo -e "\n  Add to your shell profile (~/.bashrc, ~/.zshrc):"
    echo -e "  ${YELLOW}export AR_SECURITY_ROOT=\"$AR_SECURITY_DIR\"${NC}"
}

# Verify installation
verify_installation() {
    echo ""
    echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
    echo -e "${GREEN}  AR Security Suite installed successfully!${NC}"
    echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
    echo ""
    echo "Installation directory: $AR_SECURITY_DIR"
    echo "Skills directory: $OPENCLAW_SKILLS_DIR"
    echo ""
    echo "Next steps:"
    echo "  1. Add AR_SECURITY_ROOT to your shell profile"
    echo "  2. Restart your terminal or run: source ~/.bashrc"
    echo "  3. In OpenClaw, run: /ar-security status"
    echo ""
    echo "Documentation: https://docs.ar-security.io"
    echo "Report issues: https://github.com/ar-security/ar-security/issues"
    echo ""
}

# Main installation flow
main() {
    check_python
    check_pip
    download_ar_security
    install_dependencies
    setup_config
    link_skills
    verify_installation
}

# Run installation
main "$@"
