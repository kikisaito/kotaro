#!/usr/bin/env bash
# Prueba de punta a punta del SIEM: ataques reales contra el stack y
# comprobación de que cada alerta llega a Alertmanager (y cuánto tarda).
#
#   bash scripts/siem/test-alerts.sh        # requiere el stack levantado y el seed
#
# 1. Robo de sesión: un refresh token usado dos veces   -> ReusoDeRefreshToken
# 2. Fuerza bruta desde una IP (12 intentos)             -> FuerzaBrutaDesdeIP
#    y desde otras 5 IPs contra la misma cuenta          -> AtaqueDistribuido
# 3. Un "operador" desactiva los triggers de la bitácora,
#    borra un evento y edita otro                         -> IntegridadDeLaBitacora
#
# Los atacantes corren en contenedores propios (IPs reales distintas). Al
# terminar se reactivan los triggers y se desbloquean las cuentas. Sale con
# código 1 si alguna alerta no llega en TIMEOUT segundos. Lo corre el CI.
set -uo pipefail
cd "$(dirname "$0")/../.."
set -a; . ./.env; set +a
export MSYS_NO_PATHCONV=1
TIMEOUT="${TIMEOUT:-150}"
B=https://127.0.0.1:8443
NET=kotaro_frontend
EXPECTED=(ReusoDeRefreshToken FuerzaBrutaDesdeIP AtaqueDistribuido IntegridadDeLaBitacora)

ts() { date -u +%H:%M:%S; }
say() { echo "[$(ts)] $*"; }
json() { python -I -c "import sys, json; print(json.load(sys.stdin).get('$1', ''))"; }
owner_sql() {
  docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db \
    psql -X -q -h 127.0.0.1 -U kotaro_owner -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -tA -c "$1"
}
cleanup() {
  owner_sql "ALTER TABLE kotaro.security_events ENABLE TRIGGER USER" >/dev/null 2>&1
  owner_sql "UPDATE kotaro.users SET failed_login_count = 0, locked_until = NULL WHERE username IN ('alice', 'bob')" >/dev/null 2>&1
}
trap cleanup EXIT

# Alertas activas como "nombre inicio_epoch" (el inicio más temprano de cada una).
firing() {
  docker compose exec -T alertmanager wget -qO- 'http://127.0.0.1:9093/api/v2/alerts?active=true&silenced=false&inhibited=false' \
    | python -I -c "
import sys, json
from datetime import datetime
first = {}
for a in json.load(sys.stdin):
    t = datetime.fromisoformat(a['startsAt'].replace('Z', '+00:00')).timestamp()
    n = a['labels']['alertname']
    first[n] = min(t, first.get(n, t))
for n, t in sorted(first.items()):
    print(n, int(t))" | tr -d '\r'   # docker exec en Windows agrega \r
}

# Una alerta que sigue activa de una corrida anterior conserva su inicio: no
# serviría para medir esta. Se espera a que se resuelva (sus ventanas son de
# 5 a 10 min).
for i in $(seq 1 80); do
  stale=$(firing | cut -d' ' -f1 | grep -xE "$(IFS='|'; echo "${EXPECTED[*]}")" | tr '\n' ' ')
  [ -z "$stale" ] && break
  [ "$i" -eq 1 ] && say "Esperando a que se resuelvan alertas de una corrida anterior: $stale"
  sleep 10
done

declare -A START   # inicio de cada escenario, para medir el MTTD
START[ReusoDeRefreshToken]=$(date +%s)
say "=== 1. Robo de sesión (PB-1)"
V=$(curl -sk -H 'Content-Type: application/json' -d "{\"username\":\"alice\",\"password\":\"$SEED_ALICE_PASSWORD\"}" $B/users/v1/login)
RT=$(echo "$V" | json refresh_token)
[ -n "$RT" ] || { echo "No se pudo iniciar sesión como alice (¿falta el seed?): $V" >&2; exit 1; }
for who in atacante víctima; do
  c=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT\"}" $B/auth/refresh)
  say "  $who refresca con el mismo token -> $c"
done

say "=== 2. Fuerza bruta contra bob: 1 IP con 12 intentos y 5 IPs más con 2"
attack() {
  docker run --rm --network "$NET" --entrypoint sh curlimages/curl:latest -c "
    ip=\$(hostname -i | cut -d' ' -f1); codes=''
    for i in \$(seq 1 $1); do
      codes=\"\$codes \$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
        -d '{\"username\":\"bob\",\"password\":\"incorrecta-'\$i'\"}' https://nginx:8443/users/v1/login)\"
    done
    echo \"  atacante \$ip:\$codes\""
}
START[FuerzaBrutaDesdeIP]=$(date +%s); START[AtaqueDistribuido]=${START[FuerzaBrutaDesdeIP]}
attack 12 &
for n in 1 2 3 4 5; do attack 2 & done
wait

say "=== 3. Manipulación de la bitácora (riesgo R4): triggers desactivados, un evento borrado y otro editado"
owner_sql "ALTER TABLE kotaro.security_events DISABLE TRIGGER USER" >/dev/null
START[IntegridadDeLaBitacora]=$(date +%s)
sleep 3   # que el shipper alcance a copiar los eventos de los ataques
owner_sql "DELETE FROM kotaro.security_events WHERE id = (SELECT max(id) FROM kotaro.security_events WHERE event_type = 'login_failed')" >/dev/null
owner_sql "UPDATE kotaro.security_events SET ip = '10.9.9.9' WHERE id = (SELECT max(id) FROM kotaro.security_events WHERE event_type = 'rate_limited')" >/dev/null
sleep 20  # el shipper vigila la integridad cada 15 s
owner_sql "ALTER TABLE kotaro.security_events ENABLE TRIGGER USER" >/dev/null
say "  triggers reactivados"

say "=== Esperando las alertas en Alertmanager (máx. ${TIMEOUT} s)"
declare -A SEEN
DEADLINE=$(( $(date +%s) + TIMEOUT ))
while :; do
  while read -r name started; do
    [ -n "$name" ] || continue
    for a in "${EXPECTED[@]}"; do
      if [ "$a" = "$name" ] && [ -z "${SEEN[$a]:-}" ] && [ "$started" -ge "$(( ${START[$a]} - 1 ))" ]; then
        SEEN[$a]=$(( started - ${START[$a]} ))
        say "  ✔ $a: alerta activa ${SEEN[$a]} s después del ataque (MTTD)"
      fi
    done
  done <<< "$(firing)"
  [ "${#SEEN[@]}" -eq "${#EXPECTED[@]}" ] && break
  [ "$(date +%s)" -ge "$DEADLINE" ] && break
  sleep 3
done

missing=0
for a in "${EXPECTED[@]}"; do
  [ -n "${SEEN[$a]:-}" ] || { say "  ✘ $a no llegó"; missing=1; }
done
say "Alertas activas: $(firing | cut -d' ' -f1 | tr '\n' ' ')"
if [ "$missing" -ne 0 ]; then
  echo "--- reglas del ruler"; docker compose exec -T vector wget -qO- http://loki:3100/prometheus/api/v1/rules | head -c 3000; echo
  exit 1
fi
say "OK: las ${#EXPECTED[@]} alertas llegaron"
