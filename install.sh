#!/usr/bin/env bash
# OpsAirlock v0.3.11 — Single-Step PEP-668-Safe Installer & Setup
set -euo pipefail

INSTALL_ROOT="${OPSAIRLOCK_INSTALL_DIR:-$HOME/.opsairlock/app}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] python3 (>=3.9) is required."; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "[ERROR] Docker & Docker Compose are required."; exit 1; }

mkdir -p "$INSTALL_ROOT"
cp -r "$SCRIPT_DIR/opsairlock" "$SCRIPT_DIR/bin" "$INSTALL_ROOT/"
chmod +x "$INSTALL_ROOT/bin/opsairlock" "$INSTALL_ROOT/bin/opsairlock-mcp"

if [[ -w /usr/local/bin ]]; then
  ln -sf "$INSTALL_ROOT/bin/opsairlock" /usr/local/bin/opsairlock
  ln -sf "$INSTALL_ROOT/bin/opsairlock-mcp" /usr/local/bin/opsairlock-mcp
else
  sudo ln -sf "$INSTALL_ROOT/bin/opsairlock" /usr/local/bin/opsairlock
  sudo ln -sf "$INSTALL_ROOT/bin/opsairlock-mcp" /usr/local/bin/opsairlock-mcp
fi

echo "[OK] Installed opsairlock and opsairlock-mcp to /usr/local/bin/"

if [[ "${1:-}" == "--bin-only" ]]; then
  echo "Run 'opsairlock install' whenever you are ready to initialize."
  exit 0
fi

exec /usr/local/bin/opsairlock install "$@"
