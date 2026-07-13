#!/bin/bash
# docker/up.sh — Start FelconSec AI platform
set -euo pipefail

COMPOSE_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/docker-compose.yml"

echo "=== FelconSec AI — Platform Launch ==="
echo ""

case "${1:-all}" in
  infra)
    echo "Starting infrastructure (PostgreSQL, Redis, RabbitMQ, MinIO, Qdrant)..."
    docker compose -f "$COMPOSE_FILE" up -d postgres redis rabbitmq minio qdrant
    echo "Infrastructure started."
    ;;
  app)
    echo "Starting application services (backend + frontend)..."
    docker compose -f "$COMPOSE_FILE" up -d backend frontend
    echo "Applications started."
    ;;
  all)
    echo "Starting entire platform..."
    docker compose -f "$COMPOSE_FILE" up -d
    echo "Platform started."
    echo "  Frontend:  http://localhost:3000"
    echo "  API:       http://localhost:8000"
    echo "  Docs:      http://localhost:8000/docs"
    echo "  MinIO:     http://localhost:9001"
    echo "  RabbitMQ:  http://localhost:15672"
    echo "  Qdrant:    http://localhost:6334"
    ;;
  down)
    docker compose -f "$COMPOSE_FILE" down
    echo "Platform stopped."
    ;;
  logs)
    shift || true
    docker compose -f "$COMPOSE_FILE" logs -f "${@:-}"
    ;;
  *)
    echo "Usage: $0 {all|infra|app|down|logs}"
    exit 1
    ;;
esac
