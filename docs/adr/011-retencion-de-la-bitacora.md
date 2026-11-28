# ADR-011 · Retención de la bitácora: 180 días y purga controlada

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 5.34, 8.10, 8.15

## Contexto

La bitácora guarda IPs, que son datos personales: conservarlas sin plazo contradice la minimización (ISO 27002 5.34). Pero un `DELETE` libre destruiría la inmutabilidad del [ADR-006](006-bitacora-inmutable.md). Basado en la ADR-015 de hindama.

## Decisión

Retención de **180 días**. La única vía de borrado es `kotaro.purge_security_events()`, solo para `kotaro_owner`: rechaza retenciones menores a 180 días, borra solo lo más viejo y registra un evento `events_purged` (cuántos, hasta qué fecha, quién). El trigger comprueba el mínimo **fila por fila** con independencia del parámetro. `scripts/maintenance.sh` la ejecuta a diario (cron). Migración 0004, 16 pruebas en `test_retention.py`.

## Consecuencias

Seis meses de evidencia para investigar un incidente; los datos personales no se conservan más (los respaldos, ≤ 7 días más). El owner sigue pudiendo quitar el trigger por ser dueño del esquema (riesgo R4), mitigable con un SIEM externo.

## Alternativas descartadas

Anonimizar las IPs en lugar de borrar (requeriría permitir `UPDATE`) o particionar por mes (más complejo para el volumen actual).
