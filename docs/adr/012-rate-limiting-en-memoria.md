# ADR-012 · Rate limiting en memoria con un solo worker

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: API4

## Contexto

Flask-Limiter necesita un almacenamiento compartido entre procesos para que los límites sean exactos.

## Decisión

Almacenamiento `memory://` con **un worker de Gunicorn y 8 hilos**. Nginx añade un límite por IP independiente de la app.

## Consecuencias

Sin una dependencia más (Redis). Costos: los contadores se reinician si la API se reinicia, y escalar a varios workers o réplicas exige mover el almacenamiento a Redis (hallazgos C1–C3 de [`pruebas-estres.md`](../pruebas-estres.md)).

## Alternativas descartadas

Redis desde el inicio.
