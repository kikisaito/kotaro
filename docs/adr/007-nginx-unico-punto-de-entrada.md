# ADR-007 · Nginx como único punto de entrada, con TLS

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.20, 8.21, 8.24; API8

## Contexto

La API no debe estar expuesta directamente ni hablar HTTP en claro.

## Decisión

Solo Nginx (imagen sin root) publica un puerto, en `127.0.0.1:8443`. TLS 1.2/1.3, HSTS, cabeceras de seguridad, cuerpo ≤ 16 KB, límites por IP, respuestas de error JSON y una blocklist de IPs (`scripts/ir/block-ip.sh`). La API y la BD viven en redes internas.

## Consecuencias

Un punto donde aplicar contención sin tocar la app. La app repite los controles críticos por si Nginx se desconfigura.

## Alternativas descartadas

Exponer Gunicorn directamente.
