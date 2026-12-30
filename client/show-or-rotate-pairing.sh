#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${RELAY_ENV_FILE:-${HOME}/.config/orca-relay/relay.env}"
if [ ! -f "$ENV_FILE" ]; then
  echo "Error: missing ${ENV_FILE}" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a

if [ -z "${CHANNEL_ID:-}" ]; then
  echo "Error: CHANNEL_ID not set in ${ENV_FILE}" >&2
  exit 1
fi

RELAY_BASE_WSS="${RELAY_PUBLIC_WSS:-}"
if [ -z "$RELAY_BASE_WSS" ] && [ -n "${RELAY_HOST:-}" ]; then
  RELAY_BASE_WSS="wss://${RELAY_HOST}/orca-e2ee-relay"
fi
if [ -z "$RELAY_BASE_WSS" ]; then
  echo "Error: set RELAY_HOST (e.g. relay.example.com) or RELAY_PUBLIC_WSS in ${ENV_FILE}" >&2
  exit 1
fi
RELAY_BASE_WSS="${RELAY_BASE_WSS%/}"

ORCA_BIN="${ORCA_CLI_COMMAND:-/Applications/Orca.app/Contents/Resources/bin/orca}"
if [ ! -x "$ORCA_BIN" ]; then
  ORCA_BIN="$(command -v orca)"
fi

exec "$ORCA_BIN" pair --address "${RELAY_BASE_WSS}/c/${CHANNEL_ID}" "$@"
