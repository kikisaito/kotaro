#!/usr/bin/env bash
# Crea o actualiza el rol kotaro_siem en una BD que ya existía (en una BD
# nueva lo crea solo hardened/db/03_siem_role.sql al inicializar el volumen).
#
#   bash scripts/siem-role.sh
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
: "${SIEM_DB_PASSWORD:?falta SIEM_DB_PASSWORD en .env (agrégala: python -c 'import secrets;print(secrets.token_urlsafe(32))')}"
docker compose exec -T -e PGPASSWORD="$POSTGRES_PASSWORD" -e SIEM_DB_PASSWORD db \
  psql -X -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f - < hardened/db/03_siem_role.sql
