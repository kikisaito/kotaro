#!/usr/bin/env bash
# Pruebas de estrés por módulo (ISO 27002 8.6; OWASP API4).
#
#   bash audits/stress.sh capacidad [módulos...]   # API directa, rate limiting relajado
#   bash audits/stress.sh proteccion               # a través de Nginx, límites reales
#
# capacidad:  mide cuánto aguanta cada módulo (stress) y cómo reacciona a un
#             pico (spike) y a carga sostenida (soak). Reinicia la API con
#             límites altísimos y al final la deja con los valores por defecto.
# proteccion: ataque de volumen desde una sola IP contra el login y contra el
#             resto de la API, con los límites de producción: se espera 429,
#             nunca 5xx, y que la API siga respondiendo a otros clientes.
#
# Resultados: audits/stress/<modo>/<módulo>-<perfil>.json
set -euo pipefail

MODE="${1:?Uso: bash audits/stress.sh capacidad|proteccion [módulos...]}"
shift || true
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/audits/stress/$MODE"
mkdir -p "$OUT"
export MSYS_NO_PATHCONV=1
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
IMG_K6="grafana/k6:latest"

k6run() { # red base módulo perfil
  local net="$1" base="$2" module="$3" profile="$4"
  printf '\n=== [%s] %s · %s\n' "$MODE" "$module" "$profile"
  docker run --rm --network "$net" \
    -v "$(winpath "$ROOT/tests/k6"):/scripts:ro" -v "$(winpath "$OUT"):/out" \
    -e BASE_URL="$base" -e MODULE="$module" -e PROFILE="$profile" \
    "$IMG_K6" run --quiet /scripts/stress.js 2>&1 | grep -E '^\{"module"|ERRO|level=error' || true
}

restart_api() { # LOGIN GLOBAL
  # Desde la raíz del proyecto (con MSYS_NO_PATHCONV, docker.exe en Windows no
  # entendería una ruta /c/... en -f).
  (cd "$ROOT" && LOGIN_RATE_LIMIT="$1" GLOBAL_RATE_LIMIT="$2" docker compose up -d --wait api >/dev/null 2>&1) \
    || { echo "No se pudo reiniciar la API" >&2; exit 1; }
}

case "$MODE" in
  capacidad)
    MODULES=("${@:-health login register users books refresh mixed}")
    read -r -a MODULES <<< "${MODULES[*]}"
    echo "Reiniciando la API con rate limiting relajado (solo para medir capacidad)..."
    restart_api "1000000 per minute" "1000000 per minute"
    trap 'echo; echo "Restaurando los límites por defecto..."; restart_api "5 per minute" "100 per minute"' EXIT
    for m in "${MODULES[@]}"; do
      k6run kotaro_backend http://api:8000 "$m" stress
    done
    # Pico y carga sostenida sobre los módulos más costosos y sobre la mezcla.
    k6run kotaro_backend http://api:8000 login spike
    k6run kotaro_backend http://api:8000 mixed spike
    k6run kotaro_backend http://api:8000 mixed soak
    ;;
  proteccion)
    # Con límites reales, los usuarios del setup no podrían iniciar sesión
    # desde una sola IP; el setup corre contra la API directa con un límite
    # alto y el ataque, a través de Nginx.
    k6run_protect() { # módulo perfil
      local module="$1" profile="$2"
      printf '\n=== [%s] %s · %s (a través de Nginx)\n' "$MODE" "$module" "$profile"
      docker run --rm --network kotaro_frontend \
        -v "$(winpath "$ROOT/tests/k6"):/scripts:ro" -v "$(winpath "$OUT"):/out" \
        -e BASE_URL="https://nginx:8443" -e MODULE="$module" -e PROFILE="$profile" -e USERS=1 \
        "$IMG_K6" run --quiet /scripts/stress.js 2>&1 | grep -E '^\{"module"|ERRO|level=error' || true
    }
    k6run_protect health spike
    sleep 61
    k6run_protect mixed spike
    sleep 61
    k6run_protect login spike
    ;;
  *) echo "Modo desconocido: $MODE"; exit 2 ;;
esac
echo
echo "Resultados en audits/stress/$MODE/"
