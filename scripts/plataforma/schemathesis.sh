#!/usr/bin/env bash
# Fase 12: Schemathesis contra la plataforma en marcha, con el contrato publicado.
#
# Genera peticiones a partir de plataforma/app/openapi.yaml (válidas, en el
# límite y basura) y comprueba que la API nunca responde 5xx, que el código,
# el tipo de contenido y el cuerpo de cada respuesta son los del contrato.
#
#   bash scripts/plataforma/schemathesis.sh [URL]      (por defecto https://localhost:9443)
#
# Crea su propia cuenta y la borra al final. No toca las operaciones que
# invalidarían su propia sesión (baja, cambio de contraseña, logout).
set -euo pipefail
cd "$(dirname "$0")/../.."

URL="${1:-https://localhost:9443}"
# Linux (CI): el gateway escucha solo en 127.0.0.1, así que el contenedor usa la red del host.
# Docker Desktop (Windows/macOS): llega al host por host.docker.internal.
if [ "$(uname -s)" = "Linux" ]; then
  NET=(--network host)
  INNER_URL="$URL"
else
  NET=(--add-host=host.docker.internal:host-gateway)
  INNER_URL="${URL/localhost/host.docker.internal}"
  INNER_URL="${INNER_URL/127.0.0.1/host.docker.internal}"
fi
IMAGE="schemathesis/schemathesis:4.34.4"
PY="${PYTHON:-python3}"
OUT="audits/plataforma/schemathesis"
mkdir -p "$OUT"

user="st$("$PY" -c 'import uuid; print(uuid.uuid4().hex[:10])')"
pass="St-$("$PY" -c 'import uuid; print(uuid.uuid4().hex)')"
post() { curl -sk -X POST "$URL$1" -H 'Content-Type: application/json' ${3:+-H "Authorization: Bearer $3"} -d "$2"; }
post /auth/register "{\"username\":\"$user\",\"email\":\"$user@example.com\",\"password\":\"$pass\"}" >/dev/null
token=$(post /auth/login "{\"username\":\"$user\",\"password\":\"$pass\"}" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
version=$(curl -sk "$URL/terms" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["current_version"])')
post /me/terms "{\"version\":\"$version\"}" "$token" >/dev/null
cleanup() {
  curl -sk -X DELETE "$URL/me" -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
       -d "{\"current_password\":\"$pass\",\"confirm_username\":\"$user\"}" -o /dev/null -w "baja de la cuenta de prueba: %{http_code}\n" || true
}
trap cleanup EXIT

set +e
MSYS_NO_PATHCONV=1 docker run --rm "${NET[@]}" \
  -v "$PWD/plataforma/app/openapi.yaml:/spec/openapi.yaml:ro" -v "$PWD/$OUT:/out" "$IMAGE" \
  run /spec/openapi.yaml --url "$INNER_URL" --tls-verify false \
  -H "Authorization: Bearer $token" \
  --checks not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance \
  --exclude-operation-id deleteAccount --exclude-operation-id changePassword --exclude-operation-id logout \
  --max-examples "${MAX_EXAMPLES:-15}" --report junit --report-junit-path /out/junit.xml
status=$?
set -e
exit "$status"
