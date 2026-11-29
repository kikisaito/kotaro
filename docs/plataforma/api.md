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

## Proyectos (fase 3)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /projects` | — | 200 `{items: [Project]}` (solo los del usuario) |
| `POST /projects` | `name` (1–100), `description` (≤ 500), `base_url` | 201 `Project` en `pending` (exige términos aceptados) |
| `GET /projects/{id}` | — | 200 `Project` |
| `PATCH /projects/{id}` | `name`, `description`, `base_url` (cualquiera) | 200 `Project`. **Otro host = verificar de nuevo** |
| `DELETE /projects/{id}` | `confirm_name` (el nombre exacto) | 204: borra el proyecto y todo su contenido |
| `GET /projects/{id}/verification` | — | 200 código e instrucciones de cada método |
| `POST /projects/{id}/verification/check` | `method`: `file`, `dns` o `lab` | 200 `Project` verificado, o 422 `verification_failed` con `reason` y `found` |

```json
// Project
{"id": "…", "name": "Mi API", "description": null, "base_url": "https://api.example.com/v1",
 "host": "api.example.com", "is_lab": false,
 "verification": {"status": "pending", "method": null, "verified_at": null},
 "created_at": "…", "updated_at": "…",
 "summary": {"open_findings": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
             "last_run": null, "concluded": false}}

// GET /projects/{id}/verification
{"status": "pending", "code": "Zt3…", "methods": {
  "file": {"url": "https://api.example.com/.well-known/kotaro-verification.txt", "content": "Zt3…"},
  "dns":  {"name": "api.example.com", "type": "TXT", "value": "kotaro-verification=Zt3…"},
  "lab":  {"available": false}}}
```

**Destinos permitidos** (`destination_not_allowed`, con `reason`): HTTP o HTTPS, sin usuario y contraseña en la URL, sin query ni fragmento, y nunca una IP privada, de loopback, de enlace local o de metadatos de la nube, ni nombres locales (`localhost`, `*.internal`, nombres sin punto…). Solo con el **modo laboratorio** se aceptan los destinos de `KOTARO_LAB_TARGETS`, que quedan marcados `is_lab: true` y se verifican con el método `lab`.

**Causas de una verificación fallida** (`reason`): `file_not_found` (`found`: el estado HTTP), `content_mismatch` (`found`: lo que había), `dns_missing`, `dns_error`, `dns_not_applicable` (el host es una IP), `connection_error`, `timeout`, `tls_error`, `blocked_destination` (`found`: el motivo, por ejemplo `private_address`), `lab_not_allowed`, `lab_project`.

| `code` | Estado | Cuándo |
|---|---|---|
| `terms_required` | 409 | Crear un proyecto sin haber aceptado los términos vigentes |
| `destination_not_allowed` | 422 | La URL base no es un destino permitido |
| `lab_mismatch` | 422 | Cambiar un proyecto de laboratorio a un destino público, o al revés |
| `verification_failed` | 422 | La comprobación no encontró el código |
| `active_runs` | 409 | Borrar un proyecto con una ejecución en curso |

Un proyecto ajeno responde **404**, igual que uno inexistente.

## Contrato y política (fase 4)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /projects/{id}/contracts` | El documento OpenAPI 3.0/3.1 tal cual, con `Content-Type: application/json` o `application/yaml` (≤ 5 MB) | 201 `ContractImport` |
| `POST /projects/{id}/contracts/import-url` | `url` (pasa por la guardia SSRF; puede ser otro host, nunca la red interna) | 201 `ContractImport` |
| `GET /projects/{id}/contracts` | — | 200 versiones, la más reciente primero |
| `GET /projects/{id}/contracts/{n}` | — | 200 la versión, con `warnings` completos y `diff` respecto a la anterior |
| `GET /projects/{id}/contracts/{n}/document` | — | 200 el documento original (descarga) |
| `GET /projects/{id}/operations` | `?include_retired=1` para ver también las retiradas | 200 `{items: [Operation], summary: {total, confirmed, pending}}` |
| `PATCH /projects/{id}/operations/{op}` | `policy` (o `null` para quitar la confirmación), `owner_field`, `resource_parameters` | 200 `Operation` |
| `PATCH /projects/{id}/operations` | `operation_ids` (≤ 500), `policy`, `owner_field` | 200 `{updated}` |

```json
// ContractImport
{"number": 2, "source": "file", "format": "yaml", "openapi_version": "3.0.1", "title": "VAmPI", "sha256": "…",
 "operations": 14, "warnings": [{"code": "servers_mismatch", "message": "…"}],
 "diff": {"added": ["DELETE /books/v1/{book_title}"], "removed": ["GET /createdb"], "modified": []}}

// Operation
{"id": "…", "method": "GET", "path": "/books/v1/{book_title}", "normalized_path": "/books/v1/{}",
 "operation_id": "…", "suggested_policy": "authenticated", "policy": null, "confirmed": false,
 "owner_field": null, "resource_parameters": [], "retired": false, "declares_security": true,
 "parameters": [{"name": "book_title", "in": "path", "required": true}]}
```

- **Plantillas**: `public`, `authenticated`, `owner_only`, `owner_or_admin`, `admin_only`. Las dos de propiedad exigen `owner_field` (`owner_field_required`). Cambiar a otra plantilla borra el `owner_field`.
- **Nada se prueba sin confirmar**: la política sugerida sale del contrato y de la forma de la ruta; el motor solo usa operaciones con `policy` confirmada. Un contrato puede declarar mal su seguridad (como VAmPI): por eso la confirma el usuario.
- **Operaciones estables**: una operación es `(método, ruta normalizada)`; sobrevive a nuevas versiones del contrato, con su política. Si una versión ya no la incluye queda `retired` (y vuelve si reaparece). Una operación cuyo `resource_parameters` editó el usuario lo conserva al reimportar.
- **Contratos rechazados** (`invalid_contract`, con `reason`): `empty`, `not_utf8`, `invalid_json`, `invalid_yaml` (con la línea), `yaml_alias` (anclas y alias no se admiten: evitan las bombas de expansión), `unsupported_version` (Swagger 2), `not_openapi`, `no_paths`, `no_operations`, `too_large`, `too_deep`, `too_many_operations`.
- **Avisos** (`warnings`, no bloquean): `external_ref` (nunca se sigue), `broken_ref`, `servers_mismatch` (se usa la URL base del proyecto), `duplicate_operation`, `invalid_path`.

## Identidades y recursos (fase 5)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /projects/{id}/identities` | — | 200 `{items: [Identity]}` (la anónima siempre está, primero) |
| `POST /projects/{id}/identities` | `name`, `role` (`admin`, `user`, `other`), `role_label`, `auth_type`, `credential`, `field_name`, `login_operation_id` | 201 `Identity` |
| `PATCH /projects/{id}/identities/{iid}` | `name`, `role`, `role_label`, `credential` (la reemplaza entera), `field_name`, `login_operation_id` | 200 `Identity` |
| `DELETE /projects/{id}/identities/{iid}` | — | 204: baja lógica; borra la credencial y sus recursos, y cierra sus hallazgos abiertos |
| `POST /projects/{id}/identities/{iid}/test` | `operation_id` (opcional: un GET; si no, se elige uno protegido sin parámetros) | 200 `{ok, status_code, reason, operation}` |
| `GET /projects/{id}/resources` | `?identity_id=` | 200 `{items: [Resource]}` |
| `POST /projects/{id}/resources` | `identity_id`, `resource_type`, `value` | 201 `Resource` |
| `PATCH /projects/{id}/resources/{rid}` | cualquiera de los tres | 200 `Resource` |
| `DELETE /projects/{id}/resources/{rid}` | — | 204 |
| `POST /projects/{id}/resources/discover` | — | 200 `{created, ambiguous, ambiguous_total, requests, errors}` |

**Credenciales por `auth_type`** (solo esos campos; otros, 422):

| `auth_type` | `credential` | Además |
|---|---|---|
| `bearer` | `token` | — |
| `cookie` | `value` | `field_name`: el nombre de la cookie |
| `header` | `value` | `field_name`: la cabecera (no `Host`, `Cookie`, `Content-*`, `X-Forwarded-*`…) |
| `login` | `username`, `password`; opcionales `username_field`, `password_field` (por defecto `username` y `password`) y `token_field` (ruta del token en la respuesta, como `data.token`; si no, se busca `access_token`, `auth_token`, `token`…) | `login_operation_id`: un POST o PUT del contrato. Si la respuesta no trae token pero sí `Set-Cookie`, se usa la cookie |

```json
// Identity
{"id": "…", "name": "Usuario A", "role": "user", "role_label": null, "auth_type": "bearer", "anonymous": false,
 "credential_suffix": "x9Qk", "field_name": null, "login_operation_id": null, "status": "active", "resources": 3,
 "last_tested_at": "…", "last_test_status_code": 200}
```

- **La credencial nunca vuelve**: se guarda cifrada (AES-256-GCM con el id de la identidad como dato asociado) y solo se muestra `credential_suffix`: 4 caracteres si el secreto tiene 16 o más, 2 si tiene de 8 a 15, ninguno si es más corto. Sin saltos de línea (evita inyectar cabeceras).
- **Probar y descubrir envían peticiones a la API**: exigen el proyecto verificado (`project_not_verified`). La prueba devuelve solo el código de estado y el motivo, nunca la respuesta. Un 401 marca la identidad `expired_credential`.
- **Descubrimiento**: solo GET de listado (operaciones sin parámetros que tienen un detalle `<listado>/{param}` con parámetro de recurso), como cada identidad activa. Un objeto que ven **varias** identidades no se asigna a ninguna: queda en `ambiguous` para que el usuario decida (puede ser justamente un BOLA en el listado). Máximo 100 peticiones por descubrimiento.
- `code`: `anonymous_identity` (la anónima no se edita ni se borra, ni es dueña de recursos), `identity_name_taken`, `invalid_login_operation`, `invalid_test_operation`, `no_test_operation`, `resource_taken`, `nothing_to_discover`, `credential_unreadable`.

## Ejecuciones (fase 6)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `POST /projects/{id}/runs` | `modules` (lista), `limits` (`rps` 0,5–20, por defecto 5; `max_requests` ≤ 5 000, por defecto 1 000; `max_minutes` ≤ 30, por defecto 15), `confirm_risk` | 201 `Run` en `queued` |
| `GET /projects/{id}/runs` | — | 200 `{items: [Run], available_modules: [{name, risky}]}` |
| `GET /projects/{id}/runs/{n}` | — | 200 `Run` |
| `GET /projects/{id}/runs/{n}/events` | — | 200 `text/event-stream`: eventos `progress` (el `Run` cuando cambia), `end` y, a los 5 min, `reconnect` |
| `POST /projects/{id}/runs/{n}/cancel` | — | 200 `Run`: en cola se cancela al instante; en curso, el worker se detiene en la siguiente petición |
| `POST /projects/{id}/runs/{n}/repeat` | — | 201 `Run` con la misma configuración (`repeat_of`) |

```json
// Run
{"number": 3, "status": "running", "end_reason": null,
 "config": {"modules": ["configuration"], "limits": {"rps": 5, "max_requests": 1000, "max_minutes": 15},
            "confirmed_risk": false},
 "created_at": "…", "started_at": "…", "finished_at": null, "cancel_requested": false,
 "progress": {"requests_sent": 12, "current_module": "configuration", "cells_planned": 40, "cells_evaluated": 9,
              "percent": 22},
 "repeat_of": null}
```

- **Estados**: `queued` → `running` → `completed` (`normal` o `limit_reached`), `cancelled` (`cancelled_by_user` o `verification_invalid`) o `failed` (`worker_lost`, `lost_in_queue` o `error`).
- **Una ejecución activa por proyecto** (`run_active`). Exige el proyecto verificado (`project_not_verified`); antes de empezar, el worker **vuelve a comprobar** la verificación y, si ya no vale, cancela y deja el proyecto en `pending`.
- **Módulos de riesgo** (`risky`): exigen `confirm_risk: true` en cada ejecución (`risk_confirmation_required`). Módulos desconocidos: `unknown_modules` con `available`.
- **Módulos** (fase 7; lo detectado se convierte en hallazgos en la fase 9):

| Módulo | `risky` | Qué prueba | Tipos de hallazgo |
|---|---|---|---|
| `authentication` | no | GET protegidos sin credenciales, con token vacío, inválido o con la firma alterada; secreto JWT débil (offline, sin peticiones) | `authentication.no_auth_required`, `.invalid_token_accepted`, `.weak_token_secret` |
| `configuration` | no | Cabeceras y banner, CORS con un origen ajeno, errores verbosos (ruta inexistente y JSON roto), HTTP sin TLS | `configuration.missing_header.*`, `.server_banner`, `.cors_permissive`, `.verbose_errors`, `.no_tls` |
| `object_access` | no | BOLA: con dos identidades, cada una pide el recurso de la otra (solo GET; sin línea base del dueño, `skipped`) | `object_access.foreign_resource_read` |
| `function_access` | sí | BFLA: cada identidad que no es admin (y la anónima) ejecuta las operaciones `admin_only`, solo con sus propios recursos | `function_access.admin_operation_allowed` |
| `properties` | sí | Campos de la respuesta que el contrato no declara (nivel por nivel); alta con campos protegidos (`admin`, `role`…), salvo en el login | `properties.undeclared_field_exposed`, `.mass_assignment` |
| `resource_consumption` | sí | Ráfaga de 30 GET, 12 logins fallidos con un usuario inventado, cuerpos de 64 KB y 2 MB, página de 100 000 | `resource_consumption.no_rate_limit`, `.login_no_rate_limit`, `.no_body_limit`, `.unbounded_pagination` |
| `sql_injection` | sí | Parámetros de ruta y query de los GET: comilla (error) y condiciones booleanas; nada que modifique datos | `sql_injection.error_based`, `.boolean_based` |

- **Escáneres** (fase 8): `zap` (escaneo pasivo y activo, autenticado con la primera identidad activa; alertas como `zap.alert`, una por regla, método y operación) y `nuclei` (≈ 560 plantillas HTTP para APIs —jwt, cors, swagger, graphql, debug, api, headers, token, disclosure—, sin las intrusivas; `nuclei.template_match`). Los dos son `risky`, salen solo por el proxy de salida con un permiso de la ejecución y respetan su `rps`, duración y total de peticiones. Sin configurar (`ZAP_API_KEY`, `NUCLEI_RUNNER_TOKEN`, `PROXY_CONTROL_TOKEN`), la ejecución los omite. ZAP atiende una ejecución a la vez; si está ocupado, la celda queda `skipped` tras esperar 5 min.
- **Orden**: `resource_consumption` corre al final (sus pruebas de login pueden activar el límite de la API). Un login que responde 429 o no responde omite las celdas de esa identidad en esa ejecución **sin** marcar la credencial como vencida.
- **Límites conocidos de los módulos**: la ráfaga va al ritmo de la ejecución (`rps`); un límite por encima de ese ritmo no se ve. Mass assignment solo se afirma si la respuesta (o lo creado, vía `Location`) muestra lo guardado; si no, la celda queda `skipped`. Un alta rechazada solo es `pass` si la misma alta sin campos protegidos se acepta. La escritura en recursos ajenos (`object_access.foreign_resource_write`) no se prueba: modificaría datos de otra identidad.
- **Resultados**: una fila por celda `(módulo, operación, identidad, variante)`; `variant` es la comprobación (`headers`, `cors`…) o el parámetro probado.
- **Para el frontend**: abrir el SSE al crear la ejecución y reconectar con `reconnect`; si la conexión se corta, `GET /runs/{n}` da el mismo estado.

## Hallazgos y re-testeo (fase 9)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /projects/{id}/findings` | filtros: `status`, `severity` (listas separadas por comas), `open=true`, `module`, `operation_id`, `identity_id`; `limit` (≤ 200), `offset` | 200 `{items: [Finding], total, limit, offset}`, de la más grave a la menos |
| `GET /projects/{id}/findings/{fid}` | — | 200 `Finding` + `catalog` (recomendación, referencias, mitigación del gateway), `occurrences_detail` (las 20 últimas, con evidencia) y `events` |
| `POST /projects/{id}/findings/{fid}/accept` | `reason` (`accepted_risk` / `false_positive`), `justification` (10–1000) | 200 `Finding`; desde un estado abierto, si no `invalid_transition` (409, con `current_status`) |
| `POST /projects/{id}/findings/{fid}/revert` | — | 200 `Finding` en `persistent`; solo desde `accepted` |
| `GET /projects/{id}/runs/{n}/matrix` | — | 200 `{identities, operations, cells: [{operation_id, identity_id, module, variant, verdict, expected, observed}], totals}` |

```json
// Finding
{"id": "…", "module": "object_access", "finding_type": "object_access.foreign_resource_read", "rule": null,
 "severity": "high", "title": "GET /books/v1/{book_title}: una identidad lee un recurso de otra", "status": "persistent",
 "operation": {"id": "…", "method": "GET", "path": "/books/v1/{}"}, "identity": {"id": "…", "name": "Usuario 1", "role": "user"},
 "first_run": 1, "last_run": 2, "occurrences": 2, "detected_at": "…", "resolved_at": null, "resolution_reason": null,
 "dismissal": null, "owasp": "API1:2023", "cwe": "CWE-639"}
```

- **Estados** (los asigna el worker al terminar cada celda y al cerrar la ejecución): `new` → `persistent`; `resolved` (`not_detected`) solo si la ejecución **volvió a evaluar** su celda con `pass` o `fail`; `regression` si reaparece. Lo no evaluado (celda `skipped`, ejecución cancelada antes de llegar) conserva su estado. Un `accepted` que se vuelve a detectar sigue aceptado.
- **Cierres automáticos**: al borrar una identidad (`identity_deleted`) y al importar un contrato que retira una operación (`operation_retired`).
- **Proyecto concluido** (`summary.concluded` de `GET /projects/{id}`): al menos una ejecución completada y ningún hallazgo abierto. **Repetir** una ejecución: `POST /runs/{n}/repeat` (fase 6).

## Reportes y paquete de protección (fase 10)

| Método y ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /projects/{id}/runs/{n}/report?format=json` | — | 200 `Report` (solo de una ejecución terminada; si no, `run_not_finished`) |
| `GET /projects/{id}/runs/{n}/report?format=html` | — | 200 `text/html` imprimible, con su propia CSP (sin scripts; solo su hoja de estilo, por hash) |
| `GET /projects/{id}/runs/{n}/report?format=xlsx` | — | 200 Excel: Resumen, Hallazgos y Resueltos (sin fórmulas; los textos que empiezan por `= + - @` se neutralizan) |
| `POST /projects/{id}/runs/{n}/protection-package` | — | 201 `application/zip` con `X-Package-SHA256`; solo de una ejecución `completed` (`run_not_completed`) |
| `GET /projects/{id}/protection-packages` | — | 200 `{items: [{id, run, mitigations, findings, template_version, sha256, created_at}]}` |

```json
// Report (resumido)
{"generated_at": "…", "project": {"id": "…", "name": "…", "base_url": "…", "is_lab": false},
 "run": {"number": 2, "status": "completed", "modules": ["configuration"], "requests_sent": 40, "…": "…"},
 "summary": {"detected": 9, "new": 2, "resolved_in_this_run": 1, "gateway_mitigable": 8, "code_fixes": 1,
             "by_severity": {"critical": 1, "high": 2, "medium": 2, "low": 3, "info": 1},
             "coverage": {"pass": 4, "fail": 7, "skipped": 0, "error": 0}},
 "findings": [{"title": "…", "severity": "…", "status": "…", "recommendation": "…", "gateway_mitigation": "hsts",
               "new_in_this_run": true, "evidence": {"…": "…"}}],
 "resolved": [{"title": "…", "reason": "not_detected"}]}
```

- **El paquete** (ADR-019) trae `nginx.conf` (solo las mitigaciones que piden los hallazgos de esa ejecución), `docker-compose.yml` con el gateway y el SIEM (Vector, Loki, Alertmanager), las reglas de alerta del gateway y un `LEEME.md` con lo que cubre y lo que **no** (las fallas de código y cómo corregirlas). Es determinista: la misma ejecución da el mismo `sha256`. Los falsos positivos aceptados no cuentan.
- **Comprobar el paquete**: cambiar la URL del proyecto a la del gateway, verificarla y repetir la ejecución; los hallazgos de gateway deben quedar `resolved`. Probado con VAmPI en el laboratorio (destino `vampi-gateway:8443`).

## Administración y contrato (fase 12)

| Método y ruta | Respuesta |
|---|---|
| `GET /admin/stats?days=30` | 200 métricas anónimas (solo admin con MFA y sesión con el segundo factor; si no, `403 mfa_required`) |
| `GET /admin/audit-log?limit&before_id&event_type&user_id&since` | 200 `{items, next_before_id}`, con la IP enmascarada; la BD repite la comprobación de admin |
| `GET /terms` | 200 `{current_version}`, sin sesión |
| `GET /openapi.yaml`, `GET /openapi.json` | El contrato completo ([`plataforma/app/openapi.yaml`](../../plataforma/app/openapi.yaml)), generado del código |

Además: `GET /me` trae `created_at`; `GET /runs/{n}` trae `created_resources` (`pending`, `deleted`, `failed` y `failed_items` para borrar a mano); `GET /findings/export` exporta a Excel con los filtros de la lista. **Este documento resume; el contrato manda.** La guía de uso está en [`frontend.md`](frontend.md).

## Diferencias con el laboratorio

La autenticación es la del laboratorio (`hardened/`), con dos mejoras que salieron de las pruebas de esta fase:

| Mejora | Por qué |
|---|---|
| `iat` del access token con fracciones de segundo, y los cortes de sesión se comparan exactos | Con `iat` en segundos, un token emitido en el mismo segundo que un cambio de contraseña seguía siendo válido, y el `<=` del ADR-014 dejaba fuera durante un segundo al usuario que volvía a entrar |
| Activar o quitar el MFA corta también los access tokens (`sessions_valid_after`) | Antes solo se revocaban los refresh: una sesión sin segundo factor seguía viva hasta 15 min |

El laboratorio queda como está: es el blanco que se mide (ADR-015).
