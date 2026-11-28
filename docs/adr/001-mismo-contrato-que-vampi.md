# ADR-001 · Comparar con VAmPI con el mismo contrato y las mismas pruebas

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: API1–API10 (OWASP API 2023), ISO 27002 8.29

## Contexto

Hace falta demostrar que el hardening funciona, no solo afirmarlo. Si la versión endurecida tuviera otras rutas u otro formato, una mejora en las métricas podría deberse a que se prueba otra cosa.

## Decisión

La API endurecida expone **las mismas rutas y el mismo formato de respuesta** que VAmPI. La misma colección de Postman, los mismos escenarios de k6 y el mismo escaneo de ZAP corren contra las dos (`audits/run.sh`). Las diferencias permitidas son de seguridad: códigos de estado correctos, campos sensibles fuera de las respuestas y autenticación donde falta.

## Consecuencias

Las métricas del [`reporte.md`](../reporte.md) son comparables. A cambio, se heredan algunas rutas de diseño discutible (por ejemplo, `/users/v1/{username}/email`), que se conservan y se protegen en lugar de rediseñarse.

## Alternativas descartadas

Reescribir la API con un diseño propio: más limpio, pero sin línea base medible.
