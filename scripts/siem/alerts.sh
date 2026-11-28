#!/usr/bin/env bash
# Alertas activas del SIEM, de la más grave a la menos grave.
#
#   bash scripts/siem/alerts.sh          # tabla legible
#   bash scripts/siem/alerts.sh --json   # tal cual las devuelve Alertmanager
#
# Sale con código 2 si hay alguna alerta crítica o alta (como report.sh).
set -euo pipefail
cd "$(dirname "$0")/../.."
RAW=$(docker compose exec -T alertmanager wget -qO- 'http://127.0.0.1:9093/api/v2/alerts?active=true&inhibited=false')
if [ "${1:-}" = "--json" ]; then echo "$RAW"; exit 0; fi
echo "$RAW" | python -I -c "
import sys, json
order = {'critica': 0, 'alta': 1, 'media': 2, 'info': 3}
alerts = sorted(json.load(sys.stdin), key=lambda a: (order.get(a['labels'].get('severity'), 9), a['startsAt']))
if not alerts:
    print('Sin alertas activas.')
for a in alerts:
    l = a['labels']
    who = ', '.join(f'{k}={l[k]}' for k in ('target', 'ip', 'remote_addr', 'reason') if k in l)
    print(f\"[{l.get('severity', '?').upper():7}] {a['startsAt'][:19]}Z  {l['alertname']}  {who}  {l.get('playbook', '')}\")
    print(f\"          {a['annotations'].get('summary', '')}\")
sys.exit(2 if any(a['labels'].get('severity') in ('critica', 'alta') for a in alerts) else 0)"
