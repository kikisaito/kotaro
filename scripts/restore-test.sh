#!/usr/bin/env bash
# Restauración verificada del respaldo más reciente (o del indicado).
#
#   bash scripts/restore-test.sh [kotaro-AAAAMMDDTHHMMSSZ.dump.age]
#
# Lee la llave privada del host (backups/keys/kotaro-backup.key, o la ruta en
# AGE_KEY_FILE) y se la pasa al contenedor, que la escribe en su /tmp en
# memoria: así funciona igual en Windows y en Linux sin dar permisos de
# lectura sobre la llave a otros usuarios. La llave solo vive mientras corre
# este contenedor desechable.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY="${AGE_KEY_FILE:-backups/keys/kotaro-backup.key}"
[ -f "$KEY" ] || { echo "No está la llave privada en $KEY" >&2; exit 1; }
AGE_IDENTITY="$(grep '^AGE-SECRET-KEY-' "$KEY")" \
  docker compose --profile backup run --rm restore-test restore-test.sh "$@"
