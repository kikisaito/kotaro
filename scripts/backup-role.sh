#!/usr/bin/env bash
# Crea o actualiza el rol kotaro_backup en una BD que ya existía (en una BD
# nueva lo crea solo hardened/db/02_backup_role.sql al inicializar el volumen).
#
#   bash scripts/backup-role.sh
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
: "${BACKUP_DB_PASSWORD:?falta BACKUP_DB_PASSWORD en .env (python scripts/gen-env.py o agrégala)}"
docker compose exec -T -e PGPASSWORD="$POSTGRES_PASSWORD" -e BACKUP_DB_PASSWORD db \
  psql -X -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f - < hardened/db/02_backup_role.sql
