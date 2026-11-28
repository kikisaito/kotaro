#!/usr/bin/env bash
# Mantenimiento de datos (ISO 27002 5.34 y 8.10): aplica las retenciones.
#
#   bash scripts/maintenance.sh [días_de_retención_de_la_bitácora]   # por defecto 180
#
# - Bitácora: borra los eventos de más de N días (mínimo 180, lo exige la BD)
#   con kotaro.purge_security_events(), que deja un evento events_purged.
# - Refresh tokens vencidos hace más de 7 días (purge_expired_refresh_tokens).
#
# Pensado para cron, por ejemplo una vez al día:
#   15 3 * * *  cd /ruta/kotaro && bash scripts/maintenance.sh >> logs/maintenance.log 2>&1
# Los respaldos retienen 7 copias: un evento purgado desaparece también de
# ellos en ≤ 7 días.
set -euo pipefail
cd "$(dirname "$0")/.."
DAYS="${1:-180}"
[[ "$DAYS" =~ ^[0-9]+$ ]] || { echo "Días inválidos" >&2; exit 1; }
set -a; . ./.env; set +a

docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U kotaro_owner -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -v d="$DAYS" -tA <<'SQL'
SELECT kotaro.purge_security_events(make_interval(days => :'d'::int)) AS eventos \gset
SELECT kotaro.purge_expired_refresh_tokens() AS tokens \gset
SELECT coalesce(to_char(min(created_at), 'YYYY-MM-DD'), '-') AS desde, count(*) AS total
  FROM kotaro.security_events \gset
\echo '[' `date -u +%FT%TZ` '] bitácora: ' :eventos ' evento(s) purgados (retención ' :d ' días); quedan ' :total ' desde ' :desde ' · refresh tokens purgados: ' :tokens
SQL
