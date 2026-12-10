#!/usr/bin/env bash
set -euo pipefail

# OpsAirlock v0.5.27 Installer — installs to root-owned /opt/opsairlock + /usr/local/sbin/opsairlock-priv-helper
INSTALL_DIR="/opt/opsairlock"
HELPER_DST="/usr/local/sbin/opsairlock-priv-helper"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install_priv_helper() {
  if [ -f "${SCRIPT_DIR}/bin/opsairlock-priv-helper" ]; then
    sudo install -d -m 0755 /usr/local/sbin
    sudo install -o root -g root -m 0755 "${SCRIPT_DIR}/bin/opsairlock-priv-helper" "${HELPER_DST}"
    echo "Installed root-owned helper to ${HELPER_DST}"
  fi
  if ! python3 -I -c "import yaml" >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      echo "Installing system python3-yaml for root-isolated opsairlock-priv-helper..."
      sudo apt-get update -qq && sudo apt-get install -y -qq python3-yaml || true
    elif command -v dnf >/dev/null 2>&1; then
      echo "Installing system python3-pyyaml for root-isolated opsairlock-priv-helper..."
      sudo dnf install -y -q python3-pyyaml || true
    fi
  fi
}

if command -v pipx >/dev/null 2>&1; then
  echo "Installing OpsAirlock via pipx (recommended)..."
  pipx install --force "${SCRIPT_DIR}"
  install_priv_helper
  exit 0
fi

echo "Installing OpsAirlock to ${INSTALL_DIR}..."
sudo mkdir -p "${INSTALL_DIR}"
sudo cp -R "${SCRIPT_DIR}/opsairlock" "${SCRIPT_DIR}/bin" "${SCRIPT_DIR}/templates" "${INSTALL_DIR}/"
sudo chown -R root:root "${INSTALL_DIR}"
sudo chmod -R a+rX,go-w "${INSTALL_DIR}"
sudo chmod 0755 "${INSTALL_DIR}/bin/opsairlock" "${INSTALL_DIR}/bin/opsairlock-mcp" "${INSTALL_DIR}/bin/opsairlock-priv-helper"
sudo ln -sf "${INSTALL_DIR}/bin/opsairlock" /usr/local/bin/opsairlock
sudo ln -sf "${INSTALL_DIR}/bin/opsairlock-mcp" /usr/local/bin/opsairlock-mcp
install_priv_helper
echo "Installed opsairlock v0.5.27 to /usr/local/bin/opsairlock"
