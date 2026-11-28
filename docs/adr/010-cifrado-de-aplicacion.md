# ADR-010 · Cifrado de aplicación con AES-256-GCM para los secretos

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.24

## Contexto

El cifrado de disco no protege contra un volcado de la BD ni contra un respaldo robado. Basado en la ADR-007 de hindama.

## Decisión

Los secretos de los libros y los TOTP se cifran en la API con **AES-256-GCM**; el AAD une el texto cifrado a su propósito, su fila y la versión de la llave. La llave (`DATA_ENCRYPTION_KEY`) vive solo en el entorno de la API, nunca en la BD ni en sus respaldos.

## Consecuencias

Un volcado robado no muestra los secretos, y un secreto copiado a otra fila no se descifra. Perder la llave hace irrecuperables esos datos: por eso tiene copia fuera de línea ([`politicas.md`](../politicas.md#3-política-de-secretos-y-llaves-criptográficas)).

## Alternativas descartadas

`pgcrypto` (la llave viajaría en las consultas y en los logs de la BD).
