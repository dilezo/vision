#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/vision}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

echo "[Vision] Installing into ${INSTALL_DIR}..."
sudo mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/state" "${INSTALL_DIR}/reports"
sudo cp -r "${SRC_DIR}/vision.py" "${SRC_DIR}/vision_core" "${SRC_DIR}/config.example.json" "${INSTALL_DIR}/"

if [ ! -f "${INSTALL_DIR}/config.json" ]; then
  sudo cp "${INSTALL_DIR}/config.example.json" "${INSTALL_DIR}/config.json"
  echo "[Vision] Created config.json from config.example.json (adjust tls_targets and whitelist as needed)."
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  sudo cp "${SRC_DIR}/deploy/linux/vision.service" /etc/systemd/system/vision.service
  sudo cp "${SRC_DIR}/deploy/linux/vision.timer" /etc/systemd/system/vision.timer
  sudo systemctl daemon-reload
  sudo systemctl enable --now vision.timer
  echo "[Vision] Enabled systemd timer vision.timer."
fi

echo "[Vision] Running initial test scan..."
sudo python3 "${INSTALL_DIR}/vision.py" --format all --diff
