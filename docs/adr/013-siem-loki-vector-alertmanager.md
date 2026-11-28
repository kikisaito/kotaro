# ADR-013 · SIEM con Vector, Loki y Alertmanager, y copia externa de la bitácora

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.15, 8.16, 5.25, 5.28; checklist "SIEM"

## Contexto

La detección dependía de que alguien ejecutara `scripts/ir/report.sh`: sin respuesta humana, un ataque podía pasar horas sin verse. Además, la bitácora vivía solo en la BD, y el dueño del esquema podía desactivar sus triggers y borrar la evidencia (riesgo R4 de [`amenazas.md`](../amenazas.md)).

## Decisión

Un SIEM ligero dentro del stack, sin puertos publicados (red interna `siem`):

| Pieza | Función |
|---|---|
| `siem-shipper` (`app/siem_shipper.py`) | Lee la bitácora como `kotaro_siem` (solo `SELECT` de la bitácora y de `users(id, username, role)`), la envía al colector con la cuenta y el rol ya resueltos, y **vigila su integridad**: triggers activos, eventos recientes que no desaparecen ni cambian (resumen por fila) y que no retrocede. Cursor en disco: tras un reinicio no pierde ni duplica eventos |
| Vector | Colector: syslog de Nginx (cada petición), la bitácora y el webhook de Alertmanager. Con confirmaciones de extremo a extremo para la bitácora: el shipper avanza solo cuando el evento ya está guardado en Loki |
| Loki | Almacenamiento, con la misma retención que la bitácora (180 días). Su ruler evalúa 11 reglas cada 15 s (`siem/rules/kotaro.yaml`) |
| Alertmanager | Agrupa, deduplica y enruta por severidad; el historial vuelve a Loki |
| Grafana (opcional, perfil `siem-ui`) | Panel aprovisionado, solo en `127.0.0.1:3000`, con login |

La fuente de verdad es la **bitácora** y no los logs de la API: varios eventos los genera la propia BD (el reuso de tokens, la contención de `scripts/ir/`, las purgas). Las reglas son las de `report.sh` más las que solo puede ver un SIEM: integridad de la bitácora, SIEM sin datos, escaneo y errores 5xx en el gateway.

## Consecuencias

- Detección automática en **7–14 s**, y en 18–22 s para la manipulación de la bitácora (medido con `scripts/siem/test-alerts.sh`, que también corre en el CI), en lugar de depender de una persona.
- **R4 mitigado**: manipular la bitácora dispara una alerta crítica en ≤ 30 s y la copia de Loki conserva los eventos originales (verificado: un evento borrado y otro editado en la BD siguen intactos en el SIEM).
- Cuatro servicios más: ~190 MB de RAM medidos (~330 MB con Grafana). Sus imágenes también se escanean con Trivy en el CI; las vulnerabilidades sin corrección publicada quedan como excepciones con vencimiento (`siem/trivyignore.yaml`).
- Los logs de Nginx van por UDP sin confirmación: si Loki cae se pueden perder líneas (siguen en `docker compose logs`). La bitácora no se pierde: el shipper reintenta.
- Loki y el SIEM corren en el mismo servidor: un atacante con root en el host podría borrar ambos. La mitigación completa es enviar a un SIEM en otra máquina (cambiar el destino de Vector).

## Alternativas descartadas

- **Wazuh o Elastic**: más completos (EDR, correlación avanzada), pero varios GB de RAM y mucha más configuración para este alcance.
- **Leer los logs de los contenedores con el socket de Docker**: el socket da control total del host al colector. Nginx envía por syslog y la bitácora se lee de la BD con un rol mínimo.
- **Promtail**: discontinuado en favor de Alloy; Vector es independiente del almacenamiento.
