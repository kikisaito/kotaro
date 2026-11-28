# ADR-005 · argon2id, rate limiting y bloqueo progresivo

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: API2, API4, ISO 27002 5.17, 8.5

## Contexto

VAmPI guarda contraseñas en claro y no limita los intentos de login.

## Decisión

Hash **argon2id**; mensaje y costo idénticos exista o no el usuario (hash ficticio). Límites: 5 intentos/min por IP **y** por username (Flask-Limiter) y 30/min por IP en Nginx. Bloqueo progresivo en la BD, atómico ante concurrencia: 5 fallos → 1 min, 10 → 5 min, 15 → 15 min.

## Consecuencias

Un ataque distribuido lo frena el límite por username. Costos: argon2 limita el login a ~20 peticiones/s (hallazgo C1) y el bloqueo puede dejar fuera al dueño (riesgo aceptado R3).

## Alternativas descartadas

bcrypt (aceptable, menos resistente a GPU) o solo límites por IP (no frenan ataques distribuidos).
