# ADR-014 · Contención automática ante un reuso de refresh token

- **Estado**: Aceptada · **Fecha**: 2026-11-28 · **Complementa**: [ADR-004](004-jwt-corto-y-refresh-rotado.md)
- **Controles**: OWASP API2; ISO 27002 5.26 (respuesta a incidentes), 8.5

## Contexto

Con el [ADR-004](004-jwt-corto-y-refresh-rotado.md), un reuso de refresh token revocaba la **familia** de tokens, pero el access token que el atacante ya había obtenido seguía sirviendo hasta que caducaba (15 min). El simulacro [SIM-2026-001](../simulacros/2026-11-28-robo-de-sesion.md) lo demostró: el atacante siguió leyendo el libro de la víctima después de la detección, hasta que una persona ejecutó `revoke-user.sh`. Era el riesgo residual R1 de [`amenazas.md`](../amenazas.md).

## Decisión

Al detectar el reuso, **la propia BD contiene el incidente** en la misma transacción de `rotate_refresh_token` (migración 0005):

1. Revoca **todos** los refresh tokens del usuario, no solo la familia: quien robó uno pudo robar más.
2. Fija `users.sessions_valid_after = now()`. La API rechaza todo access token emitido hasta ese instante (`sessions_revoked`), también el del atacante. Se compara con `<=` porque `iat` tiene resolución de segundos.
3. Registra `token_reuse` con `contained: true` y cuántos tokens revocó.

No bloquea la cuenta: el atacante tenía un token, no la contraseña, y la víctima tiene que poder volver a entrar. `revoke-user.sh` pasa a usar la misma marca en lugar de reutilizar `password_changed_at`.

## Consecuencias

- El atacante pierde el acceso en el **mismo instante** de la detección (antes, hasta 15 min). Verificado con 4 pruebas nuevas y repitiendo el simulacro: 401 inmediato.
- La víctima también pierde todas sus sesiones y debe iniciar sesión de nuevo. Es el costo aceptado: no se puede saber cuál de las dos sesiones es la legítima.
- Durante el mismo segundo del corte, un login nuevo de la víctima emite un token que todavía se rechaza (efecto del `<=`); un segundo después funciona.
- Un atacante que provoque reusos a propósito puede cerrar las sesiones de una víctima. Necesita un refresh token suyo, ya usado: en ese caso la cuenta ya estaba comprometida y cortar es lo correcto.

## Alternativas descartadas

- **Lista de access tokens revocados (por `jti`)**: más precisa (solo el del atacante), pero no se puede saber cuál es, y exige guardar y consultar cada token.
- **Access tokens más cortos (1–2 min)**: reduce la ventana sin cerrarla y multiplica los refrescos.
