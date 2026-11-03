#!/usr/bin/env bash
# Run every reference solution / regression suite against the running stack.
# Requires ./start.sh first. Exits non-zero on the first failure.
set -euo pipefail
cd "$(dirname "$0")"

if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
else
  DC=(docker-compose)
fi

run_suite() {
  local name="$1"; shift
  echo
  echo "==> $name"
  "$@"
  echo "PASS: $name"
}

run_suite "backend: registry + exploit integration tests" \
  "${DC[@]}" exec -T -e VULNLAB_URL=http://127.0.0.1:8000 backend \
  python -m pytest -q -p no:cacheprovider tests

# The desync rig self-hosts a throwaway copy on its own internal ports.
run_suite "desync: request smuggling + cache labs" \
  "${DC[@]}" run --rm --no-deps --entrypoint python desync verify_desync.py

run_suite "node: prototype pollution" \
  "${DC[@]}" exec -T protopollution node exploit.js

echo
echo "All reference solutions passed."
