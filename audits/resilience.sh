#!/usr/bin/env bash
# Resiliencia ante fallos de infraestructura (ISO 27002 8.14 redundancia,
# 8.16 monitoreo; OWASP API8 manejo de errores).
#
#   bash audits/resilience.sh
#
# Escenarios, siempre a través de Nginx (lo que vería un cliente):
#   1. Se cae la BD: las sondas y un endpoint de negocio deben responder 503
#      rápido y sin detalles (no colgarse ni dar 500), y recuperarse solos
#      al volver la BD, sin reiniciar la API.
#   2. Se cae la API: Nginx debe responder 502 en JSON y recuperarse al volver.
#   3. Se reinicia la API en medio de tráfico: cuántas peticiones fallan.
# Resultado: audits/stress/resiliencia.md
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
OUT="$ROOT/audits/stress/resiliencia.md"
mkdir -p "$(dirname "$OUT")"
B="https://127.0.0.1:8443"
set -a; . ./.env; set +a

req() { # método ruta [token] -> "código tiempo_s cuerpo_corto"
  local auth=()
  [ -n "${3:-}" ] && auth=(-H "Authorization: Bearer $3")
  curl -sk -m 20 -o /tmp/res_body -w '%{http_code} %{time_total}' -X "$1" "${auth[@]}" "$B$2" || echo "000 20"
  printf ' %s\n' "$(head -c 90 /tmp/res_body 2>/dev/null | tr -d '\n')"
}
wait_healthy() { docker compose up -d --wait "$1" >/dev/null 2>&1; }
row() { printf '| %s | %s | %s | %s |\n' "$1" "$2" "$3" "$4" >> "$OUT"; }

# El admin tiene MFA obligatorio: el código TOTP sale de su secreto del .env.
TOTP=$(python scripts/totp.py "$SEED_ADMIN_TOTP_SECRET")
TOKEN=$(curl -sk -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$SEED_ADMIN_PASSWORD\",\"totp\":\"$TOTP\"}" "$B/users/v1/login" \
  | python -c "import sys,json;print(json.load(sys.stdin).get('auth_token',''))")
[ -n "$TOKEN" ] || { echo "No se pudo iniciar sesión como admin (¿corriste el seed?)"; exit 1; }

{
  echo "# Resiliencia ante fallos de infraestructura"
  echo
  echo "Generado con \`bash audits/resilience.sh\` el $(date -u +%Y-%m-%dT%H:%M:%SZ), a través de Nginx."
  echo
  echo "| Escenario | Petición | Resultado (código, segundos, cuerpo) | Esperado |"
  echo "|---|---|---|---|"
} > "$OUT"

echo "== 1) Se cae la base de datos"
row "Normal" "GET /health/ready" "$(req GET /health/ready)" "200"
docker compose stop db >/dev/null 2>&1
row "BD caída" "GET /health" "$(req GET /health)" "200 (la API vive)"
row "BD caída" "GET /health/ready" "$(req GET /health/ready)" "503 rápido, sin detalles"
row "BD caída" "GET /books/v1 (con token)" "$(req GET /books/v1 "$TOKEN")" "503 rápido, sin detalles"
row "BD caída" "POST /users/v1/login" "$(curl -sk -m 20 -o /tmp/res_body -w '%{http_code} %{time_total}' -H 'Content-Type: application/json' -d '{"username":"admin","password":"x"}' "$B/users/v1/login"; printf ' %s' "$(head -c 90 /tmp/res_body)")" "503, sin detalles"
docker compose start db >/dev/null 2>&1
wait_healthy db
row "BD de vuelta" "GET /health/ready" "$(req GET /health/ready)" "200 sin reiniciar la API"
row "BD de vuelta" "GET /books/v1 (con token)" "$(req GET /books/v1 "$TOKEN")" "200"

echo "== 2) Se cae la API"
docker compose stop api >/dev/null 2>&1
row "API caída" "GET /health" "$(req GET /health)" "502 JSON de Nginx"
docker compose start api >/dev/null 2>&1
wait_healthy api
row "API de vuelta" "GET /health/ready" "$(req GET /health/ready)" "200"

echo "== 3) Reinicio de la API en medio de tráfico"
codes_file=$(mktemp)
( for _ in $(seq 1 120); do curl -sk -m 10 -o /dev/null -w '%{http_code}\n' "$B/health" >> "$codes_file"; sleep 0.1; done ) &
loop=$!
sleep 2; docker compose restart api >/dev/null 2>&1
wait $loop || true
wait_healthy api
summary=$(sort "$codes_file" | uniq -c | awk '{printf "%s×%s ", $1, $2}')
row "Reinicio con tráfico" "120 × GET /health (10/s)" "$summary" "Ventana de 502 = tiempo de arranque; sin réplicas no es cero"
rm -f "$codes_file"

echo
cat "$OUT"
