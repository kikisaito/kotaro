#!/usr/bin/env bash
# Genera el par de llaves de age para los respaldos (una vez).
#
#   bash scripts/gen-backup-key.sh
#
# - Llave PRIVADA: backups/keys/kotaro-backup.key (git la ignora). Es la única
#   forma de restaurar: guarda una copia FUERA de este equipo (gestor de
#   contraseñas, USB cifrado, papel en un sobre…). Si se pierde, los respaldos
#   son inservibles; si se filtra, cualquiera con un respaldo puede leerlo.
# - Llave PÚBLICA: se escribe en .env como BACKUP_AGE_RECIPIENT. Solo sirve
#   para cifrar: el servidor puede crear respaldos pero no leerlos.
#
# Si la llave ya existe, no la reemplaza (perderías la capacidad de restaurar
# los respaldos anteriores).
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

KEY=backups/keys/kotaro-backup.key
mkdir -p backups/keys backups/data
# El contenedor de respaldo corre como postgres (uid 70). En Linux necesita
# poder escribir en backups/data; ahí solo hay archivos cifrados con age, y
# cualquier alteración la detectan el SHA-256 y age al restaurar.
chmod 0777 backups/data 2>/dev/null || true
if [ ! -f "$KEY" ]; then
  docker compose --profile backup build -q backup
  docker run --rm --user "$(id -u):$(id -g)" -v "$(winpath "$PWD/backups/keys"):/keys" \
    kotaro-backup:dev age-keygen -o /keys/kotaro-backup.key 2>/dev/null
  chmod 600 "$KEY" 2>/dev/null || true
  echo "Llave privada creada en $KEY. Guarda una copia fuera de este equipo."
else
  echo "La llave $KEY ya existe; se reutiliza."
fi

PUB="$(sed -n 's/^# public key: //p' "$KEY")"
[ -n "$PUB" ] || { echo "No se pudo leer la llave pública de $KEY" >&2; exit 1; }
if grep -q '^BACKUP_AGE_RECIPIENT=' .env; then
  sed -i "s|^BACKUP_AGE_RECIPIENT=.*|BACKUP_AGE_RECIPIENT=$PUB|" .env
else
  printf 'BACKUP_AGE_RECIPIENT=%s\n' "$PUB" >> .env
fi
echo "BACKUP_AGE_RECIPIENT actualizado en .env ($PUB)"
