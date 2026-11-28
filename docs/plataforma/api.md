# API de la plataforma

Base: `https://localhost:9443` (gateway de la plataforma). Este documento crece con cada fase; en la fase 12 se convierte en `openapi.yaml`, verificado contra la implementación.

## Convenciones

- **JSON** en las peticiones (`Content-Type: application/json`, si no: 415) y en las respuestas. Campos desconocidos en el cuerpo: 422.
- **Autenticación**: `Authorization: Bearer <access_token>`. El access token dura 15 min; se renueva con el refresh token.
- **Errores**: `application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)), también los que genera el gateway:

  ```json
  {
    "type": "about:blank",
    "title": "Credenciales inválidas",
    "status": 401,
    "code": "invalid_credentials",
    "request_id": "8741e4122a562b93bf63e3c3f6e0bfa5"
  }
  ```

  El **`code` es estable**: el frontend decide por él, nunca por el `title`. Los errores con un `code` propio llevan `type` = `urn:kotaro:problem:<code>`. Un 422 añade `errors: [{"field", "msg"}]` (sin el valor recibido). El `request_id` enlaza con los logs del servidor.
- **Límites**: 5 intentos por minuto en login, registro y refresh, por IP y por usuario; 100 peticiones por minuto en general. Al superarlos: 429 con `Retry-After`.

## Códigos de error (fase 2)

| `code` | Estado | Cuándo |
|---|---|---|
| `validation_error` | 422 | Cuerpo inválido; ver `errors` |
| `unauthenticated` | 401 | Sin token, token inválido, vencido o de una sesión cortada |
| `invalid_credentials` | 401 | Usuario o contraseña incorrectos (mismo mensaje en los dos casos) |
| `mfa_required` | 401 / 403 | Falta el código TOTP (`mfa_required: true`), o un admin sin sesión con MFA |
| `mfa_invalid` | 401 / 403 | Código TOTP incorrecto o repetido |
| `account_locked` | 429 | Cuenta bloqueada por intentos fallidos (`Retry-After`) |
| `rate_limited` | 429 | Límite de peticiones (`Retry-After`) |
| `registration_failed` | 409 | Usuario o email ya registrados (no dice cuál) |
| `email_unavailable` | 409 | El email nuevo ya está en uso |
| `wrong_password` | 403 | La contraseña actual no es correcta (cuenta como intento fallido) |
| `terms_outdated` | 409 | Se aceptó una versión que no es la vigente (`current_version`) |
| `confirmation_mismatch` | 422 | La confirmación escrita de la baja no coincide |
| `active_runs` | 409 | Baja con ejecuciones en curso |
| `mfa_already_enabled`, `mfa_not_enabled`, `mfa_setup_required`, `admin_requires_mfa` | 409 / 403 | Estados del MFA |

## Cuentas

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /auth/register` | `username` (3–32, letras, dígitos, `_`), `email`, `password` (12–128) | 201 `User` |
| `POST /auth/login` | `username`, `password`, `totp` (si la cuenta tiene MFA) | 200 `Tokens` |
| `POST /auth/refresh` | `refresh_token` | 200 `Tokens` (el refresh anterior deja de servir) |
| `POST /auth/logout` | `refresh_token` | 204 |
| `GET /me` | — | 200 `User` |
| `PATCH /me` | `email` | 200 `User` |
| `PUT /me/password` | `current_password`, `password` | 204 (cierra todas las sesiones) |
| `POST /me/terms` | `version` (la vigente, de `User.terms.current_version`) | 200 `User` |
| `DELETE /me` | `current_password`, `confirm_username` | 204 (borra la cuenta y **todos** sus proyectos) |
| `POST /mfa/setup` | — | 200 `{secret, otpauth_uri}` (mostrar una sola vez, como QR) |
| `POST /mfa/activate` | `code` | 200 (cierra todas las sesiones: hay que volver a entrar con el código) |
| `POST /mfa/disable` | `code`, `current_password` | 200 (un admin no puede) |

```json
// User
{"id": "…", "username": "ana", "email": "ana@example.com", "role": "analyst", "mfa_enabled": false,
 "terms": {"current_version": "2026-11-28", "accepted_version": null, "accepted_at": null, "accepted": false}}

// Tokens
{"access_token": "…", "refresh_token": "…", "token_type": "Bearer", "expires_in": 900}
```

**Para el frontend**:
- Si `terms.accepted` es `false`, hay que pedir que acepte los términos antes de crear su primer proyecto (la BD lo exige).
- Un 401 con `code` = `mfa_required` en el login significa "pide el código y repite el login con `totp`".
- Un 401 en cualquier otra ruta: intentar **un** refresh; si también falla, la sesión terminó (puede haberla cortado el sistema por un reuso de token).
- **Reuso de refresh token**: si dos pestañas refrescan con el mismo token a la vez, la segunda se trata como robo de sesión y se cierran todas. El frontend debe serializar los refrescos.

## Diferencias con el laboratorio

La autenticación es la del laboratorio (`hardened/`), con dos mejoras que salieron de las pruebas de esta fase:

| Mejora | Por qué |
|---|---|
| `iat` del access token con fracciones de segundo, y los cortes de sesión se comparan exactos | Con `iat` en segundos, un token emitido en el mismo segundo que un cambio de contraseña seguía siendo válido, y el `<=` del ADR-014 dejaba fuera durante un segundo al usuario que volvía a entrar |
| Activar o quitar el MFA corta también los access tokens (`sessions_valid_after`) | Antes solo se revocaban los refresh: una sesión sin segundo factor seguía viva hasta 15 min |

El laboratorio queda como está: es el blanco que se mide (ADR-015).
