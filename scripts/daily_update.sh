#!/usr/bin/env bash
set -euo pipefail

# Safe Daily Auto-Updater for cyber-audit-agent (Ubuntu VPS, No Docker)
# - Strictly read-only against GitHub (git pull --ff-only, NEVER pushes)
# - Runs pytest before restarting; automatically rolls back if tests fail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${APP_DIR}"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Checking for updates in ${APP_DIR}..."

git fetch origin main --quiet

LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git rev-parse origin/main)"

if [ "${LOCAL_SHA}" = "${REMOTE_SHA}" ]; then
  echo "Already up to date (${LOCAL_SHA:0:8})."
  exit 0
fi

echo "New update found: ${LOCAL_SHA:0:8} -> ${REMOTE_SHA:0:8}"

if ! git pull --ff-only origin main; then
  echo "ERROR: Fast-forward pull failed (local uncommitted changes detected). Skipping update."
  exit 1
fi

if [ -x "${APP_DIR}/venv/bin/pip" ]; then
  echo "Updating Python dependencies..."
  "${APP_DIR}/venv/bin/pip" install -r requirements.txt -q
fi

if [ -x "${APP_DIR}/venv/bin/pytest" ]; then
  echo "Running pytest verification before restart..."
  if ! "${APP_DIR}/venv/bin/pytest" -q; then
    echo "ERROR: pytest failed after update! Rolling back to ${LOCAL_SHA:0:8}..."
    git reset --hard "${LOCAL_SHA}"
    exit 1
  fi
fi

echo "Update verified! Restarting cyberagent.service..."
if [ "$(id -u)" -eq 0 ]; then
  systemctl restart cyberagent
else
  sudo -n systemctl restart cyberagent || echo "Note: Restart cyberagent manually if sudoers rule is not configured."
fi

echo "Successfully updated to ${REMOTE_SHA:0:8}."
