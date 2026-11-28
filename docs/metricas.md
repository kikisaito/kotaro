# Métricas comparadas (Fase 4.3)

Generado con `python audits/summarize.py --write` a partir de `audits/before/` y `audits/after/`.
Las dos fases usan las mismas herramientas, imágenes y parámetros (ver `audits/*/VERSIONS.md`).

| Métrica | Fuente | Peso | Antes (VAmPI) | Después (endurecida) |
|---|---|---|---|---|
| Pruebas de seguridad de Newman que pasan / total | Newman | **Principal** | 1/14 | 14/14 |
| Ataques BOLA bloqueados / intentados | Newman | **Principal** | 0/3 | 3/3 |
| Intentos de login evaluados antes de frenar (misma IP) | k6 | Alto | 20 de 20 (sin 429) | 5 de 20 |
| Intentos de login evaluados antes de frenar (rotando IPs) | k6 | Alto | 20 de 20 (sin 429) | 5 de 20 |
| Hallazgos de ZAP por riesgo | ZAP | Complementario | Baja: 3, Informativa: 4 | Informativa: 3 |
| Hallazgos de Nuclei por severidad | Nuclei | Complementario | info: 13 | info: 3 |
| Hallazgos de Semgrep por severidad | Semgrep | Complementario | ERROR: 3, WARNING: 4 | WARNING: 2 |
| Pruebas funcionales que pasan / total | Newman | Control de regresión | 7/7 | 7/7 |

### Alertas de ZAP · Antes (VAmPI)

| Riesgo | Alerta |
|---|---|
| Baja | X-Content-Type-Options Header Missing |
| Baja | Cross-Origin-Resource-Policy Header Missing or Invalid |
| Baja | Server Leaks Version Information via "Server" HTTP Response Header Field |
| Informativa | Storable and Cacheable Content |
| Informativa | Non-Storable Content |
| Informativa | A Client Error response code was returned by the server |
| Informativa | Authentication Request Identified |

### Alertas de ZAP · Después (endurecida)

| Riesgo | Alerta |
|---|---|
| Informativa | Non-Storable Content |
| Informativa | A Client Error response code was returned by the server |
| Informativa | Authentication Request Identified |
