#!/usr/bin/env bash
set -euo pipefail

# OpsAirlock v0.5.3 Installer — installs to root-owned /opt/opsairlock (no $HOME symlink privilege risk)
INSTALL_DIR="/opt/opsairlock"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v pipx >/dev/null 2>&1; then
  echo "Installing OpsAirlock via pipx (recommended)..."
  pipx install --force "${SCRIPT_DIR}"
  exit 0
fi

echo "Installing OpsAirlock to ${INSTALL_DIR}..."
sudo mkdir -p "${INSTALL_DIR}"
sudo cp -R "${SCRIPT_DIR}/opsairlock" "${SCRIPT_DIR}/bin" "${SCRIPT_DIR}/templates" "${INSTALL_DIR}/"
sudo chown -R root:root "${INSTALL_DIR}"
sudo chmod -R a+rX,go-w "${INSTALL_DIR}"
sudo chmod 0755 "${INSTALL_DIR}/bin/opsairlock"
sudo ln -sf "${INSTALL_DIR}/bin/opsairlock" /usr/local/bin/opsairlock
echo "Installed opsairlock v0.5.3 to /usr/local/bin/opsairlock"
