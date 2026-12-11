#!/bin/bash

# OmniSight AI Setup Script

# Resolve the repository root once, up front, so every later step can use it.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==================================="
echo "OmniSight AI Setup"
echo "==================================="

# Create virtual environment
echo "[*] Creating virtual environment..."
python3 -m venv "$SCRIPT_DIR/osint_venv"

# Install dependencies (full runtime set: requests, colorama, dnspython, pyyaml,
# Pillow, cryptography, fastapi, uvicorn — see requirements.txt)
echo "[*] Installing dependencies..."
"$SCRIPT_DIR/osint_venv/bin/pip" install --break-system-packages -r "$SCRIPT_DIR/requirements.txt"

# Make scripts executable
echo "[*] Making scripts executable..."
chmod +x "$SCRIPT_DIR/advanced_osint_tool.py"
chmod +x "$SCRIPT_DIR/osint_gui.py"
chmod +x "$SCRIPT_DIR/run_osint.sh"

# Create output directory
echo "[*] Creating output directory..."
mkdir -p "$SCRIPT_DIR/osint_results"

echo ""
echo "[*] Setup complete!"
echo ""
echo "To use the tool:"
echo "  1. Activate virtual environment: source \"$SCRIPT_DIR/osint_venv/bin/activate\""
echo "  2. Set Groq API key (optional): export GROQ_API_KEY='your_key'"
echo "  3. Run: python \"$SCRIPT_DIR/advanced_osint_tool.py\" <target>"
