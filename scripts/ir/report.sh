#!/usr/bin/env bash
# Detección y análisis (ISO 27002 5.25 y 8.16): resumen de la bitácora de
# seguridad con reglas de alerta.
#
#   bash scripts/ir/report.sh            # última hora
#   bash scripts/ir/report.sh 24         # últimas 24 horas
#
# Termina con código 2 si alguna regla de alerta se dispara (para usarlo desde
# cron o un monitor), 0 si todo está en calma.
set -euo pipefail
cd "$(dirname "$0")/../.."
HOURS="${1:-1}"
[[ "$HOURS" =~ ^[0-9]+$ ]] || { echo "Uso: bash scripts/ir/report.sh [horas]" >&2; exit 1; }
set -a; . ./.env; set +a

q() {
  docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db \
    psql -X -h 127.0.0.1 -U kotaro_owner -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 "$@"
}
# HOURS ya se validó como entero: se puede insertar directamente (las
# variables de psql no se interpolan en comandos pasados con -c).
W="created_at > now() - make_interval(hours => $HOURS)"
WE="e.created_at > now() - make_interval(hours => $HOURS)"   # con alias, cuando se une con users

echo "=== Bitácora de seguridad: últimas ${HOURS} h ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
q -c "SELECT event_type AS evento, count(*) AS total FROM kotaro.security_events
      WHERE $W GROUP BY 1 ORDER BY 2 DESC"

echo "=== IPs con más logins fallidos o frenados"
q -c "SELECT host(ip) AS ip, count(*) FILTER (WHERE event_type = 'login_failed') AS fallidos,
             count(*) FILTER (WHERE event_type = 'rate_limited') AS frenados,
             count(DISTINCT user_id) AS cuentas, min(created_at)::time(0) AS desde, max(created_at)::time(0) AS hasta
      FROM kotaro.security_events
      WHERE $W AND event_type IN ('login_failed', 'rate_limited') AND ip IS NOT NULL
      GROUP BY ip ORDER BY 2 DESC, 3 DESC LIMIT 10"

echo "=== Cuentas más atacadas (fallos + intentos frenados por el rate limiting)"
q -c "SELECT objetivo AS cuenta, count(*) AS intentos, count(DISTINCT ip) AS ips,
             string_agg(DISTINCT host(ip), ' ') AS lista_de_ips
      FROM (SELECT e.ip, coalesce(u.username::text, e.detail->>'target') AS objetivo
              FROM kotaro.security_events e LEFT JOIN kotaro.users u ON u.id = e.user_id
             WHERE $WE AND e.ip IS NOT NULL
               AND (e.event_type = 'login_failed'
                    OR (e.event_type = 'rate_limited' AND e.detail ? 'target'))) x
      WHERE objetivo IS NOT NULL GROUP BY objetivo ORDER BY 2 DESC LIMIT 10"

echo "=== Reuso de refresh tokens (posible robo de sesión)"
# ip_reuso es quien presentó el token YA usado: suele ser la VÍCTIMA (su app
# refresca con el token que le robaron). La IP del atacante aparece entre las
# de la sesión: es quien usó el token primero (lección del simulacro PB-1).
q -c "SELECT e.created_at::timestamp(0) AS cuando, u.username AS usuario, host(e.ip) AS ip_reuso,
             string_agg(DISTINCT host(t.ip), ', ') FILTER (WHERE t.ip IS DISTINCT FROM e.ip) AS otras_ips_de_la_sesion,
             e.detail->>'family_id' AS familia
      FROM kotaro.security_events e
      LEFT JOIN kotaro.users u ON u.id = e.user_id
      LEFT JOIN kotaro.refresh_tokens t ON t.family_id = (e.detail->>'family_id')::uuid
      WHERE $WE AND e.event_type = 'token_reuse'
      GROUP BY e.id, e.created_at, u.username, e.ip ORDER BY 1 DESC LIMIT 20"

echo "=== Cuentas bloqueadas ahora"
q -c "SELECT username AS usuario, role AS rol, failed_login_count AS fallos,
             locked_until::timestamp(0) AS hasta
      FROM kotaro.users WHERE locked_until > now() ORDER BY locked_until DESC LIMIT 20"

echo "=== Accesos denegados a funciones de admin (incluido falta de MFA)"
q -c "SELECT e.created_at::timestamp(0) AS cuando, u.username AS usuario, host(e.ip) AS ip,
             e.detail->>'reason' AS motivo
      FROM kotaro.security_events e LEFT JOIN kotaro.users u ON u.id = e.user_id
      WHERE $WE AND e.event_type IN ('access_denied', 'mfa_failed')
        AND e.detail->>'reason' IN ('admin_required', 'admin_mfa_required', 'bad_or_reused_code',
                                    'activation_bad_code', 'disable_bad_code', 'disable_bad_password')
      ORDER BY 1 DESC LIMIT 20"

# Reglas de alerta: umbrales pensados para el tráfico normal de la API.
echo "=== Reglas de alerta"
alerts="$(q -tA -F'|' -c "
  SELECT 'CRÍTICA', 'Reuso de refresh token (posible robo de sesión): ' || count(*) || ' evento(s)'
    FROM kotaro.security_events WHERE $W AND event_type = 'token_reuse' HAVING count(*) > 0
  UNION ALL
  SELECT 'ALTA', 'Fuerza bruta desde ' || host(ip) || ': ' || count(*) || ' logins fallidos'
    FROM kotaro.security_events WHERE $W AND event_type = 'login_failed' AND ip IS NOT NULL
    GROUP BY ip HAVING count(*) >= 10
  UNION ALL
  -- Cuenta objetivo: el usuario del login fallido o, si el rate limiting
  -- cortó antes, el 'target' del evento rate_limited (lección del simulacro PB-2).
  SELECT 'ALTA', 'Ataque distribuido: ' || count(DISTINCT e.ip) || ' IPs contra la cuenta ' || objetivo
    FROM (SELECT e.ip, coalesce(u.username::text, e.detail->>'target') AS objetivo
            FROM kotaro.security_events e LEFT JOIN kotaro.users u ON u.id = e.user_id
           WHERE $WE AND (e.event_type = 'login_failed'
                          OR (e.event_type = 'rate_limited' AND e.detail ? 'target'))) e
   WHERE objetivo IS NOT NULL
   GROUP BY objetivo HAVING count(DISTINCT e.ip) >= 5
  UNION ALL
  SELECT 'ALTA', 'Intentos sobre una cuenta de admin: ' || count(*) || ' evento(s)'
    FROM kotaro.security_events e JOIN kotaro.users u ON u.id = e.user_id
    WHERE $WE AND u.role = 'admin' AND e.event_type IN ('login_failed', 'mfa_failed', 'login_locked')
    HAVING count(*) >= 3
  UNION ALL
  SELECT 'MEDIA', 'Cuentas bloqueadas: ' || count(DISTINCT user_id)
    FROM kotaro.security_events WHERE $W AND event_type = 'login_locked' HAVING count(DISTINCT user_id) >= 3
  UNION ALL
  SELECT 'MEDIA', 'Rate limiting activado ' || count(*) || ' veces'
    FROM kotaro.security_events WHERE $W AND event_type = 'rate_limited' HAVING count(*) >= 50
")"
if [ -z "$alerts" ]; then
  echo "Sin alertas."
  exit 0
fi
echo "$alerts" | while IFS='|' read -r sev msg; do printf '  [%s] %s\n' "$sev" "$msg"; done
echo "Siguiente paso: docs/respuesta-incidentes.md (playbook según el tipo de alerta)."
exit 2
