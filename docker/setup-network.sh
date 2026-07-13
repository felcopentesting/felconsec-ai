#!/bin/bash
# Setup isolated Docker network for pentest sandbox

echo "[+] Creating isolated pentest network..."
docker network create --internal pentest-net 2>/dev/null || echo "Network already exists"

echo "[+] Building pentest toolbox image..."
docker build -t pentest-toolbox:latest -f Dockerfile.pentest-toolbox .

echo "[+] Setup complete."
echo "[+] Test: docker run --rm --network pentest-net pentest-toolbox:latest nmap --version"
