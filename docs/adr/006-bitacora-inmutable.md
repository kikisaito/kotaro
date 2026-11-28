# ADR-006 · Bitácora de seguridad de solo inserción en la base de datos

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.15, 5.28; API9

## Contexto

Para responder a un incidente hace falta evidencia que el atacante (o un operador) no pueda borrar.

## Decisión

Tabla `security_events` con triggers que bloquean `UPDATE`, `DELETE` y `TRUNCATE` **también para el owner**. La API solo puede insertar (ni leerla). Cada evento lleva usuario, IP, ruta, detalle acotado (4 KB) y hora; los logs JSON llevan el mismo `request_id`.

## Consecuencias

Evidencia confiable para `scripts/ir/report.sh` y los playbooks. Las excepciones se limitan y se prueban: el `SET NULL` de la FK al borrar un usuario y la purga por retención ([ADR-011](011-retencion-de-la-bitacora.md)).

## Alternativas descartadas

Solo logs de contenedor (se pierden al recrearlos) o un SIEM desde el inicio (más infraestructura).
