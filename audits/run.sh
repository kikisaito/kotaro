#!/usr/bin/env bash
# Auditoría reproducible del "antes" (VAmPI) y del "después" (endurecida).
#
#   bash audits/run.sh before            # todas las herramientas contra VAmPI
#   bash audits/run.sh after             # todas contra la versión endurecida
#   bash audits/run.sh after newman k6   # solo algunas
#
# Herramientas: newman k6 semgrep zap nuclei. Todas corren en contenedores,
# con las MISMAS imágenes (fijadas por digest en audits/<fase>/VERSIONS.md),
# los mismos parámetros y unidas a la red Docker de cada versión: solo cambia
# la URL base. Los resultados quedan en audits/<fase>/.
#
# Requisitos: los dos stacks levantados
#   VAmPI:      docker compose -f vulnerable/docker-compose.yml up -d
#   Endurecida: docker compose up -d --wait && docker compose run --rm seed
set -euo pipefail

PHASE="${1:?Uso: bash audits/run.sh before|after [herramientas...]}"
shift || true
TOOLS=("${@:-newman k6 semgrep zap nuclei}")
read -r -a TOOLS <<< "${TOOLS[*]}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/audits/$PHASE"
mkdir -p "$OUT"

# Rutas para "docker -v" (en Git Bash de Windows hacen falta rutas Windows).
winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
export MSYS_NO_PATHCONV=1

# Imágenes (mismas en las dos fases).
IMG_NEWMAN="postman/newman:6-alpine"
IMG_K6="grafana/k6:latest"
IMG_SEMGREP="semgrep/semgrep:latest"
IMG_ZAP="zaproxy/zap-stable:latest"
IMG_NUCLEI="projectdiscovery/nuclei:latest"

case "$PHASE" in
  before)
    NETWORK="kotaro-vulnerable_default"
    BASE_URL="http://vampi-vulnerable:5000"
    NEWMAN_ENV="vuln.postman_environment.json"
    SRC="$ROOT/audits/before/vampi-src"
    K6_USER="name1"
    ;;
  after)
    NETWORK="kotaro_frontend"
    BASE_URL="https://nginx:8443"
    NEWMAN_ENV="hardened.postman_environment.json"
    SRC="$ROOT/hardened"         # app, migraciones, Dockerfile (sin las pruebas)
    K6_USER="alice"
    ;;
  *) echo "Fase desconocida: $PHASE (before|after)"; exit 2 ;;
esac

log() { printf '\n=== [%s] %s\n' "$PHASE" "$*"; }

# En la endurecida, el login admite 5 intentos por minuto y por IP. Docker
# puede reutilizar la IP de un contenedor anterior, así que se espera a que
# venza la ventana para que una herramienta no contamine a la siguiente.
cooldown() {
  if [ "$PHASE" = after ] && [ "${COOLDOWN_DONE:-0}" = 1 ]; then
    echo "(esperando 61 s a que venza la ventana del rate limiting...)"
    sleep 61
  fi
  COOLDOWN_DONE=1
}

reset_target() {
  if [ "$PHASE" = before ]; then
    # Estado inicial conocido de VAmPI (su /createdb, que en la endurecida no existe).
    docker run --rm --network "$NETWORK" curlimages/curl:latest -s "$BASE_URL/createdb" >/dev/null
  fi
}

run_newman() {
  log "Newman: colección de seguridad"
  cooldown
  reset_target
  docker run --rm --network "$NETWORK" \
    -v "$(winpath "$ROOT/tests/postman"):/etc/newman:ro" \
    -v "$(winpath "$OUT"):/out" \
    "$IMG_NEWMAN" run kotaro-security.postman_collection.json -e "$NEWMAN_ENV" --insecure \
      --reporters cli,json --reporter-json-export /out/newman.json \
      --reporter-cli-no-banner --reporter-cli-no-console > "$OUT/newman.txt" 2>&1 || true
  tail -n 25 "$OUT/newman.txt"
}

run_k6() {
  log "k6: fuerza bruta contra el login ($K6_USER, 20 intentos, misma IP y rotando IPs)"
  reset_target
  for spoof in 0 1; do
    cooldown
    docker run --rm --network "$NETWORK" \
      -v "$(winpath "$ROOT/tests/k6"):/scripts:ro" -v "$(winpath "$OUT"):/out" \
      -e BASE_URL="$BASE_URL" -e USERNAME="$K6_USER" -e ATTEMPTS=20 -e SPOOF_IP="$spoof" \
      -e SUMMARY="/out/k6-bruteforce-spoof$spoof.json" \
      "$IMG_K6" run --quiet /scripts/login_bruteforce.js > "$OUT/k6-bruteforce-spoof$spoof.txt" 2>&1 || true
    grep -E "códigos|RESULTADO" "$OUT/k6-bruteforce-spoof$spoof.txt" | sed 's/.*msg="//; s/" source=console//'
    # El segundo escenario usa otro usuario para no medir el bloqueo del primero.
    K6_USER="${K6_USER}_2"
  done
}

run_semgrep() {
  # p/python y p/flask (los del plan) solos no marcan nada en VAmPI; se suman
  # p/security-audit y p/owasp-top-ten, con la misma configuración en ambas fases.
  log "Semgrep: p/python p/flask p/security-audit p/owasp-top-ten sobre $(basename "$SRC")"
  docker run --rm -v "$(winpath "$SRC"):/src:ro" -v "$(winpath "$OUT"):/out" "$IMG_SEMGREP" \
    semgrep scan --config p/python --config p/flask --config p/security-audit --config p/owasp-top-ten \
      --exclude tests --metrics=off --quiet --json --output /out/semgrep.json /src || true
  docker run --rm -v "$(winpath "$OUT"):/out:ro" --entrypoint python3 "$IMG_SEMGREP" -c '
import json, collections
d = json.load(open("/out/semgrep.json"))
c = collections.Counter(r["extra"]["severity"] for r in d["results"])
print("hallazgos por severidad:", dict(c) or "ninguno", "| errores:", len(d.get("errors", [])))'
}

run_zap() {
  log "ZAP API scan (activo) con la especificación OpenAPI de VAmPI"
  reset_target
  mkdir -p "$OUT/zap"
  cp "$ROOT/docs/openapi-vampi.yml" "$OUT/zap/openapi.yml"
  # -O sobrescribe el "servers" de la especificación con la URL de la fase.
  # Sin autenticación en ambas fases (mismos parámetros); ver docs/hallazgos.md.
  docker run --rm --network "$NETWORK" -v "$(winpath "$OUT/zap"):/zap/wrk:rw" "$IMG_ZAP" \
    zap-api-scan.py -t /zap/wrk/openapi.yml -f openapi -O "$BASE_URL" \
      -r zap.html -J zap.json -w zap.md -I > "$OUT/zap/zap.txt" 2>&1 || true
  rm -f "$OUT/zap/openapi.yml"
  grep -E "^(FAIL-NEW|WARN-NEW|PASS):" "$OUT/zap/zap.txt" | tail -n 3 || true
}

run_nuclei() {
  log "Nuclei: exposición y mala configuración"
  reset_target
  docker volume create kotaro-nuclei >/dev/null
  # Las plantillas se descargan una vez en el volumen y se reutilizan: la fase
  # "after" usa exactamente las mismas que la "before".
  if [ "$PHASE" = before ]; then
    docker run --rm -v kotaro-nuclei:/root "$IMG_NUCLEI" -ut -silent >/dev/null 2>&1 || true
  fi
  docker run --rm --network "$NETWORK" -v kotaro-nuclei:/root -v "$(winpath "$OUT"):/out" "$IMG_NUCLEI" \
    -u "$BASE_URL" -tags exposure,misconfig,token,jwt,cors,sqli,debug,tech -duc -silent -nc \
    -jsonl -o /out/nuclei.jsonl > "$OUT/nuclei.txt" 2>&1 || true
  echo "hallazgos: $(wc -l < "$OUT/nuclei.jsonl" 2>/dev/null || echo 0)"
}

versions() {
  {
    echo "# Versiones de la auditoría ($PHASE)"
    echo
    echo "- Fecha: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "- Objetivo: $BASE_URL (red Docker $NETWORK)"
    echo
    echo "| Herramienta | Imagen |"
    echo "|---|---|"
    for img in "$IMG_NEWMAN" "$IMG_K6" "$IMG_SEMGREP" "$IMG_ZAP" "$IMG_NUCLEI"; do
      echo "| ${img%%:*} | \`$(docker image inspect "$img" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "$img")\` |"
    done
    echo
    echo "- Plantillas de Nuclei: $(docker run --rm -v kotaro-nuclei:/root "$IMG_NUCLEI" -tv 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | tail -1 || echo '?')"
  } > "$OUT/VERSIONS.md"
}

for tool in "${TOOLS[@]}"; do
  case "$tool" in
    newman) run_newman ;;
    k6) run_k6 ;;
    semgrep) run_semgrep ;;
    zap) run_zap ;;
    nuclei) run_nuclei ;;
    *) echo "Herramienta desconocida: $tool" ;;
  esac
done
versions
log "Listo. Resultados en audits/$PHASE/"
