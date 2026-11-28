#!/usr/bin/env bash
# Contención (ISO 27002 5.26): bloquea una IP o red en Nginx, al instante.
#
#   bash scripts/ir/block-ip.sh 203.0.113.7 "fuerza bruta INC-001"
#   bash scripts/ir/block-ip.sh 203.0.113.0/24 "red del atacante"
#   bash scripts/ir/block-ip.sh --remove 203.0.113.7
#   bash scripts/ir/block-ip.sh --list
#
# Nginx ve la IP real del cliente ($remote_addr), así que X-Forwarded-For no
# sirve para esquivar el bloqueo. Cada bloqueo es un archivo en
# nginx/blocklist/ (git los ignora). Valida la configuración antes de recargar:
# si nginx -t falla, deshace el cambio.
set -euo pipefail
cd "$(dirname "$0")/../.."
DIR=nginx/blocklist
mkdir -p "$DIR"
export MSYS_NO_PATHCONV=1

reload() {
  if docker compose exec -T nginx nginx -t >/dev/null 2>&1; then
    docker compose exec -T nginx nginx -s reload >/dev/null 2>&1
    return 0
  fi
  return 1
}
fname() { echo "$DIR/block-$(echo "$1" | tr './:' '___').conf"; }

case "${1:-}" in
  --list)
    cat "$DIR"/*.conf 2>/dev/null || echo "(sin bloqueos)"; exit 0 ;;
  --remove)
    f="$(fname "${2:?Uso: --remove <ip>}")"
    [ -f "$f" ] || { echo "No hay bloqueo para $2" >&2; exit 1; }
    rm -f "$f"; reload && echo "Desbloqueada $2" ;;
  "")
    sed -n '2,12p' "$0"; exit 1 ;;
  *)
    ip="$1"; reason="${2:-sin motivo}"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]] \
      || { echo "IP o red IPv4 inválida: $ip" >&2; exit 1; }
    f="$(fname "$ip")"
    printf '# %s · %s\ndeny %s;\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${reason//[^[:alnum:] _.:-]/}" "$ip" > "$f"
    if reload; then
      echo "Bloqueada $ip ($reason)"
    else
      rm -f "$f"; reload || true
      echo "nginx -t rechazó el bloqueo; deshecho" >&2; exit 1
    fi ;;
esac
