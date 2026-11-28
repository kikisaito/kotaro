#!/usr/bin/env bash
# Simulacro reproducible: PB-1 robo de sesión (docs/respuesta-incidentes.md, sección 6).
# Ataca el entorno LOCAL (docker compose levantado y con seed) y aplica el playbook.
# Deja bloqueos e IPs/cuentas bloqueadas: ciérralo como indica el informe del simulacro.
set -uo pipefail
cd "$(dirname "$0")/../../.."
set -a; . ./.env; set +a
export MSYS_NO_PATHCONV=1
B=https://127.0.0.1:8443
ts() { date -u +%H:%M:%S; }
say() { echo "[$(ts)] $*"; }
json() { python -I -c "import sys,json;d=json.load(sys.stdin);print(d.get(sys.argv[1],''))" "$1"; }
# El atacante: un contenedor en la red frontend (otra IP), hablando con Nginx.
attacker() { docker run --rm --network kotaro_frontend curlimages/curl:latest -sk "$@"; }
ATK_IP=$(docker run --rm --network kotaro_frontend --entrypoint sh curlimages/curl:latest -c 'hostname -i' | awk '{print $1}')

say "=== FASE 0: la víctima (alice) inicia sesión desde su equipo"
V=$(curl -sk -H 'Content-Type: application/json' -d "{\"username\":\"alice\",\"password\":\"$SEED_ALICE_PASSWORD\"}" $B/users/v1/login)
V_REFRESH=$(echo "$V" | json refresh_token); V_ACCESS=$(echo "$V" | json auth_token)
say "víctima: sesión abierta (refresh ${V_REFRESH:0:12}…)"

say "=== FASE 1 (ATAQUE): el atacante ($ATK_IP) roba el refresh token y lo usa primero"
A=$(attacker -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$V_REFRESH\"}" https://nginx:8443/auth/refresh)
A_ACCESS=$(echo "$A" | json auth_token)
[ -n "$A_ACCESS" ] && say "atacante: obtuvo un par nuevo de tokens (ataque inicialmente exitoso)"
say "atacante lee los libros de alice: $(attacker -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $A_ACCESS" https://nginx:8443/books/v1/libro-alice-1)"
T_ATTACK=$(date +%s)

say "=== FASE 2: la app de la víctima refresca con su token (el mismo que robaron)"
R=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$V_REFRESH\"}" $B/auth/refresh)
say "víctima: refresh -> $R (reuso detectado: la BD corta TODAS las sesiones de alice, también los access tokens)"
say "atacante intenta refrescar con su token nuevo: $(attacker -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$(echo "$A" | json refresh_token)\"}" https://nginx:8443/auth/refresh)"
say "access token que obtuvo el atacante, sin intervención humana: GET libro -> $(attacker -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $A_ACCESS" https://nginx:8443/books/v1/libro-alice-1) (esperado 401: contención automática, migración 0005; antes daba 200 hasta 15 min)"

say "=== FASE 3 (DETECCIÓN): el administrador corre el reporte"
bash scripts/ir/report.sh 1 > /tmp/drill1-report.txt 2>&1; RC=$?
T_DETECT=$(date +%s)
sed -n '/Reuso de refresh/,/^$/p' /tmp/drill1-report.txt | head -6
sed -n '/Reglas de alerta/,$p' /tmp/drill1-report.txt
say "report.sh terminó con código $RC (2 = hay alertas)"

say "=== FASE 4 (CONTENCIÓN): PB-1"
bash scripts/ir/revoke-user.sh alice 60
bash scripts/ir/block-ip.sh "$ATK_IP" "PB-1 simulacro robo de sesion"
T_CONTAIN=$(date +%s)

say "=== FASE 5 (VERIFICACIÓN)"
say "access token robado del atacante -> $(attacker -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $A_ACCESS" https://nginx:8443/books/v1/libro-alice-1) (esperado 403: IP bloqueada en Nginx)"
# El token robado usado desde otra IP (p. ej. si el atacante cambia de red):
say "el mismo token desde otra IP -> $(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $A_ACCESS" $B/books/v1/libro-alice-1) (esperado 401: invalidado)"
say "el access token de la víctima de antes del incidente -> $(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $V_ACCESS" $B/me) (esperado 401)"
say "login de alice durante el bloqueo -> $(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"username\":\"alice\",\"password\":\"$SEED_ALICE_PASSWORD\"}" $B/users/v1/login) (esperado 429)"
echo "MÉTRICAS: detección $((T_DETECT - T_ATTACK)) s tras el ataque · contención $((T_CONTAIN - T_DETECT)) s tras la detección"
echo "ATK_IP=$ATK_IP"
