#!/bin/sh
# Variables (referencias a las del servicio Postgres de Railway):
#   PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE   el superusuario de la BD gestionada
#   PLATFORM_OWNER_DB_PASSWORD PLATFORM_APP_DB_PASSWORD PLATFORM_WORKER_DB_PASSWORD
set -eu
export PGSSLMODE="${PGSSLMODE:-prefer}"
for i in $(seq 1 60); do
  pg_isready -q && break
  echo "esperando a la BD ($i)"; sleep 2
done
exists=$(psql -tAc "SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_owner','platform_app','platform_worker')")
if [ "$exists" = "3" ]; then
  echo "La BD ya está inicializada: nada que hacer."
  exit 0
fi
psql -v ON_ERROR_STOP=1 -f /init/01_init.sql
echo "BD inicializada."
