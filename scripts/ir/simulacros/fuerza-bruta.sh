#!/usr/bin/env bash
# Simulacro reproducible: PB-2 fuerza bruta distribuida (docs/respuesta-incidentes.md, sección 6).
# Ataca el entorno LOCAL (docker compose levantado y con seed) y aplica el playbook.
# Deja bloqueos e IPs/cuentas bloqueadas: ciérralo como indica el informe del simulacro.
set -uo pipefail
cd "$(dirname "$0")/../../.."
set -a; . ./.env; set +a
export MSYS_NO_PATHCONV=1
ts() { date -u +%H:%M:%S; }
say() { echo "[$(ts)] $*"; }

say "=== FASE 1 (ATAQUE): 6 atacantes, cada uno en su contenedor (IP propia), 4 intentos contra bob"
T_ATTACK=$(date +%s)
pids=()
for n in 1 2 3 4 5 6; do
  docker run --rm --name "atacante-$n" --network kotaro_frontend --entrypoint sh curlimages/curl:latest -c '
    ip=$(hostname -i | cut -d" " -f1); codes=""
    for i in 1 2 3 4; do
      c=$(curl -sk -o /dev/null -w "%{http_code}" -H "Content-Type: application/json" \
          -d "{\"username\":\"bob\",\"password\":\"Adivina-$RANDOM$i\"}" https://nginx:8443/users/v1/login)
      codes="$codes $c"
    done
    echo "atacante $ip:$codes"' &
  pids+=($!)
done
wait "${pids[@]}"
say "bob intenta entrar con su contraseña correcta -> $(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"username\":\"bob\",\"password\":\"$SEED_BOB_PASSWORD\"}" https://127.0.0.1:8443/users/v1/login) (429: la cuenta quedó protegida, también para él)"

say "=== FASE 2 (DETECCIÓN)"
bash scripts/ir/report.sh 1 > /tmp/drill2-report.txt 2>&1; RC=$?
T_DETECT=$(date +%s)
sed -n '/Cuentas más atacadas/,/^$/p' /tmp/drill2-report.txt
sed -n '/Cuentas bloqueadas/,/^$/p' /tmp/drill2-report.txt
sed -n '/Reglas de alerta/,$p' /tmp/drill2-report.txt
say "report.sh -> código $RC"

say "=== FASE 3 (ANÁLISIS): ¿algún login exitoso desde las IPs atacantes?"
IPS=$(docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db psql -X -h 127.0.0.1 -U kotaro_owner -d kotaro -tA -c "
  SELECT string_agg(DISTINCT host(e.ip), ' ') FROM kotaro.security_events e LEFT JOIN kotaro.users u ON u.id = e.user_id
  WHERE coalesce(u.username::text, e.detail->>'target') = 'bob' AND e.ip IS NOT NULL
    AND e.event_type IN ('login_failed', 'rate_limited') AND e.created_at > now() - interval '2 minutes'" | tr -d '\r')
# Salvaguarda: una IP con accesos legítimos recientes (la víctima, un NAT
# compartido o, en este laboratorio, una IP de contenedor reutilizada) no se
# bloquea automáticamente: pasa a revisión manual.
KNOWN=$(docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db psql -X -h 127.0.0.1 -U kotaro_owner -d kotaro -tA -c "
  SELECT string_agg(DISTINCT host(ip), ' ') FROM kotaro.security_events WHERE event_type = 'login_success'
  AND ip IS NOT NULL AND created_at > now() - interval '7 days'" | tr -d '\r')
BLOCK=""; REVIEW=""
for ip in $IPS; do case " $KNOWN " in *" $ip "*) REVIEW="$REVIEW $ip";; *) BLOCK="$BLOCK $ip";; esac; done
say "a bloquear (sin historial legítimo):${BLOCK:- ninguna}"
say "a revisión manual (con accesos legítimos recientes):${REVIEW:- ninguna}"
OK=$(docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db psql -X -h 127.0.0.1 -U kotaro_owner -d kotaro -tA -c "
  SELECT count(*) FROM kotaro.security_events WHERE event_type = 'login_success'
  AND created_at > now() - interval '10 minutes' AND host(ip) = ANY(string_to_array('$IPS', ' '))" | tr -d '\r')
say "IPs atacantes registradas: $IPS"
say "logins exitosos desde esas IPs: $OK (0 = ninguna cuenta comprometida, no hace falta PB-1)"

say "=== FASE 4 (CONTENCIÓN): bloquear las IPs atacantes"
for ip in $BLOCK; do bash scripts/ir/block-ip.sh "$ip" "PB-2 simulacro fuerza bruta"; done
T_CONTAIN=$(date +%s)

say "=== FASE 5 (VERIFICACIÓN)"
docker run --rm --network kotaro_frontend --entrypoint sh curlimages/curl:latest -c \
  'echo "nuevo intento desde $(hostname -i | cut -d" " -f1) -> $(curl -sk -o /dev/null -w "%{http_code}" -H "Content-Type: application/json" -d "{\"username\":\"bob\",\"password\":\"x\"}" https://nginx:8443/users/v1/login)"'
say "un usuario legítimo desde otra red sigue entrando: alice -> $(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"username\":\"alice\",\"password\":\"$SEED_ALICE_PASSWORD\"}" https://127.0.0.1:8443/users/v1/login)"
echo "MÉTRICAS: detección $((T_DETECT - T_ATTACK)) s tras el inicio del ataque · contención $((T_CONTAIN - T_DETECT)) s tras la detección"
echo "IPS=$IPS"
