#!/usr/bin/env bash
set -euo pipefail

RELAY_DIR="${RELAY_DIR:-/opt/orca-e2ee-relay}"
LOCK_FILE="${RELAY_LOCK_FILE:-${RELAY_DIR}/watchdog.lock}"
LOG_FILE="${RELAY_LOG_FILE:-${RELAY_DIR}/relay.log}"
ENV_FILE="${RELAY_ENV_FILE:-/etc/orca-e2ee-relay/relay.env}"
NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] fatal: node binary not found (set NODE_BIN or add node to PATH)" >&2
  exit 1
fi

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  exit 0
fi

echo "$$" > "${RELAY_DIR}/watchdog.pid"
CHILD_PID=""
STOPPING=0

cleanup() {
  STOPPING=1
  if [ -n "$CHILD_PID" ] && kill -0 "$CHILD_PID" 2>/dev/null; then
    kill "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  rm -f "${RELAY_DIR}/watchdog.pid" "${RELAY_DIR}/relay.pid"
  exit 0
}
trap cleanup TERM INT

while [ "$STOPPING" -eq 0 ]; do
  if [ -f "$ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
  fi
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] watchdog starting relay.mjs" >> "$LOG_FILE"
  "$NODE_BIN" "${RELAY_DIR}/relay.mjs" >> "$LOG_FILE" 2>&1 &
  CHILD_PID=$!
  echo "$CHILD_PID" > "${RELAY_DIR}/relay.pid"
  EXIT_CODE=0
  wait "$CHILD_PID" || EXIT_CODE=$?
  CHILD_PID=""
  rm -f "${RELAY_DIR}/relay.pid"
  if [ "$STOPPING" -ne 0 ]; then
    break
  fi
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] relay.mjs exited (code=${EXIT_CODE}); restarting in 1s" >> "$LOG_FILE"
  sleep 1
done
