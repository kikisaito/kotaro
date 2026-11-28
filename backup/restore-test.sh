#!/usr/bin/env bash
# Restauración verificada de un respaldo (ISO 27002 8.13 y 5.30).
#
#   docker compose --profile backup run --rm restore-test [archivo.dump.age]
#
# Restaura el respaldo (por defecto, el más reciente) en una BD DESECHABLE
# (servicio restore-db) y comprueba que el resultado es utilizable:
#   1. El SHA-256 coincide (el archivo no se alteró ni se corrompió).
#   2. Se descifra con la llave privada y pg_restore termina sin errores.
#   3. La versión del esquema coincide con el manifiesto.
#   4. Los datos están: conteos de filas iguales a los del manifiesto.
#   5. Los controles de seguridad sobrevivieron: RLS en books, triggers
#      (bitácora de solo inserción, admin con MFA), permisos por columna.
# Mide el tiempo total: es el RTO real de una restauración.
#
# Variables: PGHOST/PGUSER/PGPASSWORD de la BD desechable (superusuario),
#            AGE_IDENTITY_FILE (llave privada), BACKUP_DIR (/backups).
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/backups}"
# La llave privada llega como archivo montado (AGE_IDENTITY_FILE) o, en el CI,
# como variable (AGE_IDENTITY); en ese caso se escribe en /tmp (tmpfs).
if [ -n "${AGE_IDENTITY:-}" ]; then
  umask 077; printf '%s
' "$AGE_IDENTITY" > /tmp/age.key; AGE_IDENTITY_FILE=/tmp/age.key
fi
: "${AGE_IDENTITY_FILE:?Falta la llave privada de age (AGE_IDENTITY_FILE o AGE_IDENTITY)}"
file="${1:-$(ls -1t "$BACKUP_DIR"/kotaro-*.dump.age | head -1)}"
file="$( [ -f "$file" ] && echo "$file" || echo "$BACKUP_DIR/$file")"
name="$(basename "$file")"
manifest="$file.json"
start=$(date +%s)
fails=0
ok()   { echo "  OK    $*"; }
fail() { echo "  FALLA $*"; fails=$((fails + 1)); }

echo "[restauración] $name -> ${PGHOST}"

# 1. Integridad.
( cd "$(dirname "$file")" && sha256sum --check --quiet "$name.sha256" ) \
  && ok "SHA-256 coincide" || { fail "SHA-256 no coincide: archivo alterado o corrupto"; exit 1; }

# 2. BD limpia con los roles que el volcado referencia (dueños y permisos),
#    tomados del manifiesto. Se crean sin login: solo hacen falta como nombres.
export PGDATABASE=postgres
roles="$(sed -n 's/.*"roles": "\([^"]*\)".*/\1/p' "$manifest")"
psql -X -q -v ON_ERROR_STOP=1 -v roles="$roles" <<'SQL'
SET client_min_messages = warning;
DROP DATABASE IF EXISTS kotaro_restore;
SELECT format('CREATE ROLE %I NOLOGIN', r)
  FROM unnest(string_to_array(:'roles', ',')) AS r
 WHERE r <> '' AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
CREATE DATABASE kotaro_restore;
SQL

# 3. Descifrar en streaming y restaurar (el volcado en claro no toca el disco).
if age --decrypt --identity "$AGE_IDENTITY_FILE" "$file" \
     | pg_restore --exit-on-error --no-password -d kotaro_restore 2>/tmp/restore.err; then
  ok "descifrado con la llave privada y restaurado sin errores"
else
  fail "la restauración falló: $(head -c 300 /tmp/restore.err)"; exit 1
fi
export PGDATABASE=kotaro_restore
q() { psql -X -tA -c "$1"; }

# 4. Esquema y datos contra el manifiesto.
want_schema="$(sed -n 's/.*"alembic_version": "\([^"]*\)".*/\1/p' "$manifest")"
got_schema="$(q 'SELECT version_num FROM kotaro.alembic_version')"
[ "$got_schema" = "$want_schema" ] && ok "versión del esquema $got_schema" \
  || fail "versión del esquema $got_schema, se esperaba $want_schema"

want_counts="$(sed -n 's/.*"row_counts": "\([^"]*\)".*/\1/p' "$manifest")"
got_counts="$(psql -X -tA -F'=' -c "
  SELECT 'users', count(*) FROM kotaro.users UNION ALL
  SELECT 'books', count(*) FROM kotaro.books UNION ALL
  SELECT 'refresh_tokens', count(*) FROM kotaro.refresh_tokens UNION ALL
  SELECT 'security_events', count(*) FROM kotaro.security_events" | paste -sd, -)"
# La bitácora puede crecer entre el volcado y el conteo del manifiesto (la
# API sigue escribiendo); el resto debe coincidir exactamente.
strip_events() { echo "$1" | tr ',' '\n' | grep -v '^security_events=' | paste -sd, -; }
[ "$(strip_events "$got_counts")" = "$(strip_events "$want_counts")" ] \
  && ok "conteos de filas: $got_counts" \
  || fail "conteos de filas $got_counts, manifiesto $want_counts"
[ "$(q 'SELECT count(*) > 0 FROM kotaro.users')" = "t" ] && ok "hay usuarios" || fail "no hay usuarios"

# 5. Controles de seguridad.
[ "$(q "SELECT relrowsecurity FROM pg_class WHERE oid = 'kotaro.books'::regclass")" = "t" ] \
  && ok "RLS activo en books" || fail "RLS no está activo en books"
[ "$(q "SELECT count(*) FROM pg_policies WHERE tablename = 'books' AND policyname = 'books_owner_only'")" = "1" ] \
  && ok "política books_owner_only" || fail "falta la política de RLS"
for t in security_events_no_update_delete users_protect_last_admin users_admin_requires_mfa books_before_update; do
  [ "$(q "SELECT count(*) FROM pg_trigger WHERE tgname = '$t' AND NOT tgisinternal")" = "1" ] \
    && ok "trigger $t" || fail "falta el trigger $t"
done
if psql -X -q -c "BEGIN; UPDATE kotaro.security_events SET path = 'x'
                  WHERE id = (SELECT min(id) FROM kotaro.security_events); ROLLBACK;" >/dev/null 2>&1 \
   && [ "$(q 'SELECT count(*) > 0 FROM kotaro.security_events')" = "t" ]; then
  fail "la bitácora restaurada se pudo modificar"
else
  ok "bitácora de solo inserción (UPDATE rechazado)"
fi
[ "$(q "SELECT has_column_privilege('kotaro_app', 'kotaro.users', 'role', 'INSERT')")" = "f" ] \
  && [ "$(q "SELECT has_table_privilege('kotaro_app', 'kotaro.users', 'SELECT')")" = "t" ] \
  && ok "permisos por columna de kotaro_app" || fail "los permisos de kotaro_app no se restauraron"
[ "$(q "SELECT count(*) FROM kotaro.users WHERE role = 'admin' AND mfa_enabled_at IS NULL")" = "0" ] \
  && ok "ningún admin sin MFA" || fail "hay administradores sin MFA"
# Cifrado en reposo (migración 0003): el respaldo no trae secretos en claro.
if [ "$(q "SELECT count(*) FROM information_schema.columns
           WHERE table_schema = 'kotaro' AND table_name = 'books' AND column_name = 'secret_enc'")" = "1" ]; then
  [ "$(q "SELECT count(*) FROM information_schema.columns
          WHERE table_schema = 'kotaro' AND table_name = 'books' AND column_name = 'secret'")" = "0" ] \
    && ok "sin columna de secretos en claro" || fail "existe una columna de secretos en claro"
  [ "$(q "SELECT coalesce(bool_and(get_byte(secret_enc, 0) = 1), true) FROM kotaro.books")" = "t" ] \
    && ok "secretos de libros cifrados (AES-256-GCM)" || fail "hay secretos sin el formato cifrado"
fi

elapsed=$(( $(date +%s) - start ))
psql -X -q -d postgres -c "DROP DATABASE kotaro_restore" >/dev/null
if [ "$fails" -eq 0 ]; then
  echo "[restauración] VERIFICADA en ${elapsed} s (RTO medido)"
else
  echo "[restauración] ${fails} comprobación(es) fallida(s)"; exit 1
fi
