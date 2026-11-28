#!/usr/bin/env bash
# Contención (ISO 27002 5.26): corta YA todas las sesiones de un usuario.
#
#   bash scripts/ir/revoke-user.sh <usuario> [minutos_de_bloqueo]   # por defecto 60
#
# - Revoca todos sus refresh tokens (revoke_user_tokens).
# - Invalida al instante sus access tokens vigentes: fija sessions_valid_after
#   a ahora (migración 0005), y require_auth rechaza los tokens emitidos hasta
#   ese instante. Lo mismo que hace la BD sola ante un reuso de token.
# - Bloquea la cuenta los minutos indicados (el login responde 429).
# - Deja constancia en la bitácora (tokens_revoked, motivo incident_response).
# No cambia la contraseña: si se sospecha que está comprometida, el usuario
# debe cambiarla al recuperar el acceso (playbook PB-1 / PB-3).
set -euo pipefail
cd "$(dirname "$0")/../.."
USER_NAME="${1:?Uso: bash scripts/ir/revoke-user.sh <usuario> [minutos]}"
MINUTES="${2:-60}"
[[ "$USER_NAME" =~ ^[a-zA-Z0-9_]{3,32}$ ]] || { echo "Usuario inválido" >&2; exit 1; }
[[ "$MINUTES" =~ ^[0-9]+$ ]] || { echo "Minutos inválidos" >&2; exit 1; }
set -a; . ./.env; set +a

docker compose exec -T -e PGPASSWORD="$OWNER_DB_PASSWORD" db \
  psql -X -q -h 127.0.0.1 -U kotaro_owner -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
       -v u="$USER_NAME" -v m="$MINUTES" -tA <<'SQL'
BEGIN;
SELECT id AS uid FROM kotaro.users WHERE username = :'u' \gset
\if :{?uid}
  SELECT kotaro.revoke_user_tokens(:'uid') AS revocados \gset
  UPDATE kotaro.users
     SET sessions_valid_after = now(),
         locked_until = GREATEST(coalesce(locked_until, now()), now() + make_interval(mins => :'m'::int))
   WHERE id = :'uid';
  INSERT INTO kotaro.security_events (event_type, user_id, detail)
  VALUES ('tokens_revoked', :'uid',
          jsonb_build_object('reason', 'incident_response', 'refresh_revoked', :'revocados'::int,
                             'locked_minutes', :'m'::int));
  COMMIT;
  \echo 'Sesiones cortadas para ' :u ': ' :revocados ' refresh token(s) revocados, access tokens invalidados, cuenta bloqueada ' :m ' min.'
\else
  ROLLBACK;
  \echo 'No existe el usuario ' :u
  \quit 1
\endif
SQL
