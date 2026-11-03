#!/usr/bin/env bash
# Build and start the whole VULNLAB stack, wait for health, print URLs.
set -euo pipefail
cd "$(dirname "$0")"

OPEN_BROWSER=1
BUILD=1
for arg in "$@"; do
  case "$arg" in
    --no-build)   BUILD=0 ;;
    --no-browser) OPEN_BROWSER=0 ;;
    -h|--help)
      echo "usage: ./start.sh [--no-build] [--no-browser]"
      exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed or not on PATH." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "The Docker daemon is not running." >&2
  exit 1
fi
if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  echo "Docker Compose v2 is required." >&2
  exit 1
fi

[ -f .env ] || { cp .env.example .env; echo "==> created .env from .env.example"; }

echo "==> building and starting the stack"
if [ "$BUILD" -eq 1 ]; then
  "${DC[@]}" up -d --build
else
  "${DC[@]}" up -d
fi

echo "==> waiting for http://127.0.0.1:8080/healthz"
for _ in $(seq 1 120); do
  if curl -fsS --max-time 3 http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 2
done

if [ "${ready:-0}" -ne 1 ]; then
  echo "The stack did not become healthy in time. Recent logs:" >&2
  "${DC[@]}" ps
  "${DC[@]}" logs --tail 80
  exit 1
fi

cat <<'EOF'

    VULNLAB is up.

    Dashboard        http://127.0.0.1:8080/ui/
    Landing page     http://127.0.0.1:8080/
    OpenAPI / docs   http://127.0.0.1:8080/docs
    Lab catalogue    http://127.0.0.1:8080/api/labs
    Desync rig       http://127.0.0.1:9000  (smuggling)
                     http://127.0.0.1:9010  (cache)
    Prototype poll.  http://127.0.0.1:9020  (Node)

    Stop:   ./stop.sh          Logs: docker compose logs -f
    Verify: ./verify.sh

EOF

if [ "$OPEN_BROWSER" -eq 1 ]; then
  if command -v xdg-open >/dev/null 2>&1; then xdg-open http://127.0.0.1:8080/ui/ >/dev/null 2>&1 || true
  elif command -v open >/dev/null 2>&1; then open http://127.0.0.1:8080/ui/ >/dev/null 2>&1 || true
  fi
fi
