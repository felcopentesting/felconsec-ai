#!/usr/bin/env bash
# FelconSec AI — Environment Setup Script
set -euo pipefail

echo "=== FelconSec AI Bootstrap ==="
echo ""

# ── Prerequisites ──────────────────────────────────────────────────────────
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

echo "[1/6] Checking prerequisites..."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 required"; exit 1; }
command -v node >/dev/null 2>&1 || { echo "ERROR: node required"; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "ERROR: npm required"; exit 1; }

# ── Python Virtual Environment ─────────────────────────────────────────────
echo "[2/6] Setting up Python virtual environment..."
cd backend
if [ ! -d .venv ]; then
    python3 -m venv .venv
fi
source .venv/bin/activate
pip install --quiet --upgrade pip setuptools
pip install --quiet -r requirements.txt

# Check for security tools
echo ""
echo "  Security tools availability:"
for tool in nmap amass sublist3r httpx katana nuclei naabu trufflehog semgrep whatweb wafw00f; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "  ✓ $tool"
    else
        echo "  ✗ $tool (optional)"
    fi
done

# ── Frontend ───────────────────────────────────────────────────────────────
echo ""
echo "[3/6] Setting up frontend..."
cd "$PROJECT_ROOT/frontend"
if [ ! -d node_modules ]; then
    npm ci 2>/dev/null || npm install
fi

# ── Environment ────────────────────────────────────────────────────────────
echo ""
echo "[4/6] Creating .env files..."
cd "$PROJECT_ROOT"
if [ ! -f backend/.env ]; then
    cat > backend/.env << 'ENVEOF'
FELCONSEC_ENV=development
FELCONSEC_LOG_LEVEL=debug
FELCONSEC_API_HOST=0.0.0.0
FELCONSEC_API_PORT=8000

# Database
FELCONSEC_DB_HOST=localhost
FELCONSEC_DB_PORT=5432
FELCONSEC_DB_USER=felconsec
FELCONSEC_DB_PASS=changeme
FELCONSEC_DB_NAME=felconsec

# Cache
FELCONSEC_REDIS_HOST=localhost
FELCONSEC_REDIS_PORT=6379

# Queue
FELCONSEC_RABBITMQ_HOST=localhost
FELCONSEC_RABBITMQ_PORT=5672

# Storage
FELCONSEC_MINIO_HOST=localhost
FELCONSEC_MINIO_PORT=9000
FELCONSEC_MINIO_USER=felconsec
FELCONSEC_MINIO_PASS=changeme

# Vector DB
FELCONSEC_QDRANT_HOST=localhost
FELCONSEC_QDRANT_PORT=6333

# LLM Provider
FELCONSEC_LLM_PROVIDER=hermes
FELCONSEC_LLM_API_URL=http://localhost:11434/v1
FELCONSEC_LLM_MODEL=big-pickle

# Auth
FELCONSEC_SECRET_KEY=dev-secret-key-change-in-production
FELCONSEC_USER=admin
FELCONSEC_PASS=felconsec
ENVEOF
    echo "  Created backend/.env"
else
    echo "  backend/.env exists"
fi

# ── Docker Infrastructure ──────────────────────────────────────────────────
echo ""
echo "[5/6] Starting infrastructure services..."
if command -v docker >/dev/null 2>&1; then
    echo "  Docker available. Starting services with docker compose..."
    cd "$PROJECT_ROOT"
    docker compose -f docker/docker-compose.yml up -d postgres redis rabbitmq minio qdrant 2>/dev/null || {
        echo "  WARNING: Could not start Docker services. Start them manually:"
        echo "    docker compose -f docker/docker-compose.yml up -d"
    }
else
    echo "  Docker not available. Start services manually (PostgreSQL, Redis, RabbitMQ, MinIO, Qdrant)."
fi

# ── Database ───────────────────────────────────────────────────────────────
echo ""
echo "[6/6] Database setup..."
cd "$PROJECT_ROOT/backend"
if [ -f .venv/bin/python ]; then
    .venv/bin/python -c "
import asyncio
from felconsec.database import db
async def init():
    await db.initialize()
    print('  Database initialized')
asyncio.run(init())
" 2>/dev/null && echo "  Database tables created" || echo "  WARNING: Database init failed (DB may not be running)"
fi

echo ""
echo "=== Setup Complete ==="
echo ""
echo "Start the backend:   cd backend && source .venv/bin/activate && python main.py"
echo "Start the frontend:  cd frontend && npm run dev"
echo "Open dashboard:      http://localhost:3000"
echo "API docs:            http://localhost:8000/docs"
echo "Default credentials: admin / felconsec"
