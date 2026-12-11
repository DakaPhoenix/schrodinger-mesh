#!/usr/bin/env bash
set -euo pipefail
BAK_DIR="$(ls -dt /opt/daka-shield-validators.bak.* 2>/dev/null | head -n 1 || true)"
if [[ -z "$BAK_DIR" ]]; then
  echo "No backup found at /opt/daka-shield-validators.bak.*" >&2
  exit 1
fi
echo "Rolling back validators using $BAK_DIR..."
docker compose -f /opt/schrodinger-mesh/deploy/vps-validators/docker-compose.yml down || true
cd "$BAK_DIR"
docker compose up -d --build
echo "Rollback complete."
