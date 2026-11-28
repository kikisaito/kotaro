#!/usr/bin/env bash
# Respaldo cifrado de la BD (ISO 27002 8.13; regla 3-2-1).
#
#   docker compose --profile backup run --rm backup
#
# 1. pg_dump (formato custom) como kotaro_backup: rol de solo lectura.
# 2. Cifrado en streaming con age y la LLAVE PÚBLICA: el volcado en claro
#    nunca toca el disco, y este contenedor puede cifrar pero no descifrar
#    (la llave privada se guarda fuera de línea).
# 3. SHA-256 y un manifiesto con la versión del esquema y los conteos.
# 4. Retención: conserva las últimas BACKUP_RETENTION copias.
# 5. Copia externa con rclone (si BACKUP_OFFSITE_REMOTE está definido), con
#    la misma retención.
#
# Variables: PGHOST, PGDATABASE, PGUSER, PGPASSWORD, BACKUP_AGE_RECIPIENT,
#            BACKUP_RETENTION (7), BACKUP_DIR (/backups), BACKUP_OFFSITE_REMOTE
#            y la configuración de rclone por entorno (RCLONE_CONFIG_*).
set -euo pipefail
umask 077

: "${BACKUP_AGE_RECIPIENT:?Falta BACKUP_AGE_RECIPIENT (bash scripts/gen-backup-key.sh)}"
: "${PGHOST:?}" "${PGDATABASE:?}" "${PGUSER:?}" "${PGPASSWORD:?}"
BACKUP_DIR="${BACKUP_DIR:-/backups}"
RETENTION="${BACKUP_RETENTION:-7}"
OFFSITE="${BACKUP_OFFSITE_REMOTE:-}"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
name="kotaro-${ts}.dump.age"
tmp="$BACKUP_DIR/.${name}.partial"
trap 'rm -f "$tmp"' EXIT
start=$(date +%s)

echo "[respaldo] pg_dump de ${PGDATABASE}@${PGHOST} como ${PGUSER}, cifrado con age"
pg_dump --format=custom --compress=9 --no-password --serializable-deferrable \
  | age --encrypt --recipient "$BACKUP_AGE_RECIPIENT" --output "$tmp"
mv "$tmp" "$BACKUP_DIR/$name"
trap - EXIT

sha="$(sha256sum "$BACKUP_DIR/$name" | cut -d' ' -f1)"
echo "$sha  $name" > "$BACKUP_DIR/$name.sha256"

# Manifiesto (sin datos personales): versión del esquema y conteos de filas
# tomados justo después del volcado, como referencia para la restauración.
schema="$(psql -X -tA -c 'SELECT version_num FROM kotaro.alembic_version')"
counts="$(psql -X -tA -F'=' -c "
  SELECT 'users', count(*) FROM kotaro.users UNION ALL
  SELECT 'books', count(*) FROM kotaro.books UNION ALL
  SELECT 'refresh_tokens', count(*) FROM kotaro.refresh_tokens UNION ALL
  SELECT 'security_events', count(*) FROM kotaro.security_events" | paste -sd, -)"
# Roles que el volcado referencia (dueños y permisos): la restauración los
# crea antes, para que los permisos por columna y RLS queden idénticos.
roles="$(psql -X -tA -c "SELECT string_agg(rolname, ',' ORDER BY rolname) FROM pg_roles
                         WHERE rolname !~ '^pg_' AND rolname <> current_user OR rolname = 'kotaro_backup'")"
cat > "$BACKUP_DIR/$name.json" <<JSON
{"file": "$name", "created_utc": "$ts", "bytes": $(stat -c %s "$BACKUP_DIR/$name"),
 "sha256": "$sha", "alembic_version": "$schema", "row_counts": "$counts", "roles": "$roles",
 "pg_dump": "$(pg_dump --version | awk '{print $3}')", "encryption": "age (X25519)"}
JSON

# Retención local.
mapfile -t old < <(ls -1t "$BACKUP_DIR"/kotaro-*.dump.age 2>/dev/null | tail -n +$((RETENTION + 1)))
for f in "${old[@]}"; do rm -f "$f" "$f.sha256" "$f.json"; done

echo "[respaldo] $name ($(stat -c %s "$BACKUP_DIR/$name") bytes, sha256 ${sha:0:16}…) en $(( $(date +%s) - start )) s"
echo "[respaldo] copias locales: $(ls -1 "$BACKUP_DIR"/kotaro-*.dump.age | wc -l) (retención $RETENTION); borradas: ${#old[@]}"

# Copia externa (el "1" de 3-2-1).
if [ -n "$OFFSITE" ]; then
  rclone mkdir "$OFFSITE" >/dev/null 2>&1 || true
  rclone copy --no-traverse "$BACKUP_DIR/$name" "$OFFSITE"
  rclone copy --no-traverse "$BACKUP_DIR/$name.sha256" "$OFFSITE"
  rclone copy --no-traverse "$BACKUP_DIR/$name.json" "$OFFSITE"
  # Verifica que la copia remota sea idéntica (tamaño y hash).
  rclone check --one-way --include "$name" "$BACKUP_DIR" "$OFFSITE" >/dev/null 2>&1 \
    || { echo "[respaldo] ERROR: la copia externa no coincide" >&2; exit 1; }
  mapfile -t remote_old < <(rclone lsf --files-only --include 'kotaro-*.dump.age' "$OFFSITE" | sort -r | tail -n +$((RETENTION + 1)))
  for f in "${remote_old[@]}"; do
    rclone deletefile "$OFFSITE/$f"; rclone deletefile "$OFFSITE/$f.sha256" || true; rclone deletefile "$OFFSITE/$f.json" || true
  done
  echo "[respaldo] copia externa verificada en $OFFSITE ($(rclone lsf --files-only --include 'kotaro-*.dump.age' "$OFFSITE" | wc -l) copias)"
else
  echo "[respaldo] AVISO: sin BACKUP_OFFSITE_REMOTE no hay copia fuera del sitio (3-2-1 incompleto)"
fi
