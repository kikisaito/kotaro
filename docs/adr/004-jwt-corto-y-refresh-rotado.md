# ADR-004 · JWT de vida corta y refresh tokens rotados con detección de reuso

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: API2, ISO 27002 5.17, 8.5

## Contexto

VAmPI firma sus JWT con un secreto escrito en el código (`SECRET_KEY = 'random'`, hallazgo H18): cualquiera que lea el repositorio puede forjar tokens, y no hay forma de revocar una sesión.

## Decisión

Access token **HS256 de 15 min** con `aud`, `iss`, `type` y `amr`. Refresh token de 7 días, opaco, guardado **solo como hash**, de **un solo uso**: cada uso emite uno nuevo de la misma familia. Si se presenta uno ya usado, se revoca **toda la familia** (`token_reuse`). Cambiar la contraseña o el rol invalida todo (`password_changed_at`).

## Consecuencias

Un robo de refresh token se detecta en el primer uso legítimo posterior. Riesgo residual: el access token ya emitido al atacante sigue vivo hasta 15 min (R1 de [`amenazas.md`](../amenazas.md)); se contiene con `revoke-user.sh`.

## Alternativas descartadas

Sesiones en servidor (más estado) o JWT largos sin refresh (sin revocación).
