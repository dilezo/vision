#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AGENTS_DIR="${HOME}/Library/LaunchAgents"
PLIST_NAME="com.vision.audit.plist"
TARGET_PLIST="${AGENTS_DIR}/${PLIST_NAME}"

mkdir -p "${AGENTS_DIR}" "${SRC_DIR}/state" "${SRC_DIR}/reports"

if [ ! -f "${SRC_DIR}/config.json" ]; then
  cp "${SRC_DIR}/config.example.json" "${SRC_DIR}/config.json"
  echo "[Vision] Created config.json from config.example.json."
fi

sed "s|__VISION_DIR__|${SRC_DIR}|g" "${SRC_DIR}/deploy/macos/${PLIST_NAME}" > "${TARGET_PLIST}"

if command -v launchctl >/dev/null 2>&1; then
  UID_NUM="$(id -u)"
  launchctl bootout "gui/${UID_NUM}" "${TARGET_PLIST}" >/dev/null 2>&1 || true
  launchctl bootstrap "gui/${UID_NUM}" "${TARGET_PLIST}" 2>/dev/null || launchctl load -w "${TARGET_PLIST}"
  echo "[Vision] Installed and loaded ${TARGET_PLIST} (daily at 06:15 + RunAtLoad)."
fi

echo "[Vision] Running initial scan..."
python3 "${SRC_DIR}/vision.py" --format all --diff
