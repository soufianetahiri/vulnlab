#!/usr/bin/env bash
# Stop the stack. Pass --volumes to also delete lab data.
set -euo pipefail
cd "$(dirname "$0")"

if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
else
  DC=(docker-compose)
fi

if [ "${1:-}" = "--volumes" ]; then
  echo "==> stopping VULNLAB and deleting lab data"
  "${DC[@]}" down --volumes --remove-orphans
else
  echo "==> stopping VULNLAB (data volume is kept)"
  "${DC[@]}" down --remove-orphans
fi
