# Guía para el frontend de Kotaro

Versión 1.0 · fase 12 · el contrato manda: [`plataforma/app/openapi.yaml`](../../plataforma/app/openapi.yaml)
(también en `GET /openapi.yaml` y `GET /openapi.json` de la API en marcha).

Esta guía cuenta **cómo** usar la API; el **qué** exacto (rutas, cuerpos, respuestas) está en el contrato, que
se genera del código y se comprueba en cada prueba (`tests/test_contract.py`: las 59 operaciones, una por una,
validando sus respuestas reales). Genera tus tipos y tu cliente desde el contrato, no a mano.

## 1. Lo esencial

| Tema | Regla |
|---|---|
| URL base | `https://<servidor>:9443` (el gateway de la plataforma). En desarrollo, `https://localhost:9443` con el certificado de `nginx/gen-dev-cert.sh` |
| Formato | JSON en UTF-8. Fechas en ISO 8601 con zona (`2026-11-29T03:28:28+00:00`) |
| Errores | RFC 9457, `application/problem+json`: `{type, title, status, code, request_id, …}`. **Decide por `code`**, nunca por `title` (es texto para personas y puede cambiar). Muestra `request_id` en los errores: con él se encuentra la petición en la bitácora |
| Respuestas cerradas | El contrato declara `additionalProperties: false`, pero el cliente debe **ignorar campos que no conozca** y tratar un valor nuevo de un enum como genérico (lección D2 de hindama): así una versión nueva de la API no rompe el frontend |
| Límites | `429` con `Retry-After` (segundos). Respeta ese tiempo; no reintentes en bucle |
| Sin CORS por defecto | La API no acepta orígenes ajenos salvo los de `PLATFORM_CORS_ORIGINS`. Lo recomendado es un **BFF** (el servidor del frontend llama a la API), como hizo hindama |

## 2. Sesión

1. **Registro**: `register` → `getTerms` (sin sesión, para mostrar la versión) → `login` → `acceptTerms`. Sin aceptar la versión vigente, crear un proyecto responde `409 terms_required` (con `current_version`); aceptar una versión que ya no es la vigente responde `409 terms_outdated`.
2. **Login**: `login {username, password}`; con el MFA activo además `totp`. Sin el código responde `401 mfa_required` (y `mfa_invalid` si es incorrecto): pide el código y repite. Cuenta bloqueada por intentos: `429 account_locked` con `Retry-After`.
3. **Tokens**: `access_token` (JWT, `expires_in` segundos) y `refresh_token` (un solo uso).
   - Guarda el access token **en memoria** y el refresh token en una cookie `HttpOnly; Secure; SameSite=Strict` del BFF. Nunca en `localStorage`.
   - Antes de que venza, `refreshTokens {refresh_token}` devuelve un par nuevo. **Reusar** un refresh token ya usado revoca todas las sesiones de la cuenta (es la señal de un robo): manda al usuario a iniciar sesión.
   - `logout {refresh_token}` cierra esa sesión.
4. **Perfil**: `getMe` trae `role` (`analyst` / `admin`), `mfa_enabled`, `created_at` («miembro desde») y el estado de los términos.
5. **MFA**: `setupMfa` devuelve `secret` y `otpauth_uri` (muéstralo como QR **una vez**), `activateMfa {code}`. Activar o cambiar la contraseña corta todas las sesiones: vuelve al login.
6. **Baja**: `deleteAccount {current_password, confirm_username}` borra la cuenta y todos sus proyectos (`409 active_runs` si hay una ejecución en curso).

## 3. Flujo del analista, pantalla por pantalla

| Pantalla | Operaciones | Notas |
|---|---|---|
| Proyectos | `listProjects`, `createProject` | `summary` trae los hallazgos abiertos por severidad, la última ejecución y `concluded` (al menos una completada y nada abierto) |
| Verificación | `getVerification`, `checkVerification {method}` | Tres métodos: archivo en `/.well-known/kotaro-verification.txt`, registro DNS TXT, o `lab` (solo en modo laboratorio). Falla con `422 verification_failed` y un `reason`. Cambiar la URL del proyecto la reinicia |
| Contrato | `importContract` (cuerpo YAML o JSON), `importContractFromUrl`, `listContracts`, `getContractVersion` (`diff`: added / removed / modified) | `422 invalid_contract` con `reason` (por ejemplo `yaml_alias`: no se admiten anclas) |
| Política | `listOperations`, `updateOperations` (en bloque), `updateOperation` | Nada se usa sin confirmar. Las plantillas de propiedad piden `owner_field` (`422 owner_field_required`) |
| Identidades | `listIdentities`, `createIdentity`, `testIdentity`, `updateIdentity`, `deleteIdentity` | La credencial se cifra y **nunca vuelve**; solo `credential_suffix`. La anónima existe siempre y no se borra |
| Recursos | `listResources`, `createResource`, `discoverResources` | El descubrimiento separa los ambiguos (compartidos entre identidades) para revisión |
| Ejecutar | `listRuns` (`available_modules` con `risky`), `createRun {modules, limits, confirm_risk}` | Módulos de riesgo: pide confirmación explícita (`422 risk_confirmation_required`). Una ejecución activa por proyecto (`409 run_active`) |
| Progreso | `streamRunEvents` (SSE) o `getRun` | Ver §4 |
| Resultado | `getRunMatrix`, `listFindings`, `getFinding`, `acceptFinding`, `revertFinding`, `exportFindings` | Ver §5 |
| Reporte y protección | `getRunReport?format=json|html|xlsx`, `createProtectionPackage`, `listProtectionPackages` | Solo de ejecuciones terminadas (`409 run_not_finished`); el paquete, de una **completada** (`409 run_not_completed`) |

## 4. Progreso en vivo (SSE)

```js
const es = new EventSource(`/api/projects/${pid}/runs/${n}/events`)   // a través del BFF, con la sesión
es.addEventListener("progress", e => render(JSON.parse(e.data)))       // el Run cuando cambia
es.addEventListener("end", e => { render(JSON.parse(e.data)); es.close() })
es.addEventListener("reconnect", () => { es.close(); reopen() })        // cada conexión dura como mucho 5 min
```

Como mucho **2 streams por usuario** (y 4 en total): uno más responde `429 too_many_streams` con `Retry-After`; en ese caso usa `getRun` cada 2–3 s. Cierra el stream al salir de la pantalla.

`EventSource` no permite la cabecera `Authorization`: el BFF debe abrir el stream con el token y retransmitirlo.
Si el stream se corta, `getRun` devuelve el mismo estado: vale como respaldo (cada 2–3 s).

## 5. Hallazgos

- **Estados**: `new` → `persistent`; `resolved` solo si la ejecución **volvió a evaluar** esa celda y no lo encontró; `regression` si reaparece; `accepted` lo decide el usuario. Explica en la interfaz que «resuelto» significa «se volvió a probar», no «no apareció».
- **Lista**: filtros `status`, `severity` (listas separadas por comas), `open=true`, `module`, `operation_id`, `identity_id`; `limit` ≤ 200 y `offset`. Ordenada de la más grave a la menos.
- **Agrupar**: por `finding_type` (+ `rule` en ZAP y Nuclei), nunca por `title`.
- **Aceptar**: `acceptFinding {reason: accepted_risk|false_positive, justification (10–1000)}`; `revertFinding` lo deshace. Las dos devuelven el detalle completo: redibuja con él. `409 invalid_transition` trae `current_status`.
- **Detalle**: `catalog.recommendation` es lo que el usuario debe hacer; `catalog.gateway_mitigation` dice si el paquete de protección lo cubre (si es nulo, se corrige en el código). La evidencia viene enmascarada.
- **Matriz**: `getRunMatrix` da identidades × operaciones, con una celda por módulo y `variant` (la comprobación concreta).

## 6. Descargas

| Qué | Operación | Tipo |
|---|---|---|
| Reporte imprimible | `getRunReport?format=html` | `text/html` con su propia CSP; ábrelo en una pestaña nueva o en un iframe *sandbox* |
| Reporte en Excel | `getRunReport?format=xlsx` | `.xlsx` |
| Hallazgos filtrados | `exportFindings` | `.xlsx`, máx. 5 000 (`422 export_too_large`) |
| Paquete de protección | `createProtectionPackage` | `.zip`; la cabecera `X-Package-SHA256` identifica la versión |
| Contrato subido | `getContractDocument` | YAML o JSON |

El BFF debe relevar el cuerpo binario sin leerlo ni guardarlo.

## 7. Administración

Solo `role = admin` **con MFA activo y una sesión iniciada con el segundo factor**: si no, `403 mfa_required`
(llévalo a activar o a iniciar sesión con el código). El admin **no ve proyectos ni hallazgos de nadie**.

- `getAdminStats?days=30`: totales y actividad diaria (`new_users`, `projects_created`, `runs_started`…), hallazgos por módulo, OWASP y severidad, días hasta resolver y regresiones. Todo anónimo.
- `listAuditLog?limit&before_id&event_type&user_id&since`: la bitácora, de la más reciente a la más antigua; para la página siguiente, `before_id = next_before_id`. La IP llega enmascarada (`/24`).

## 8. Códigos de error

Genéricos: `bad_request`, `unauthenticated`, `forbidden`, `not_found`, `method_not_allowed`, `conflict`,
`payload_too_large`, `unsupported_media_type`, `validation_error` (con `errors: [{field, msg}]`), `rate_limited`,
`internal_error`, `unavailable`.

De negocio: `terms_required`, `terms_outdated`, `invalid_credentials`, `account_locked`, `mfa_required`,
`mfa_invalid`, `mfa_setup_required`, `mfa_already_enabled`, `mfa_not_enabled`, `admin_requires_mfa`,
`wrong_password`, `email_unavailable`, `registration_failed`, `confirmation_mismatch`, `active_runs`, `last_admin`,
`destination_not_allowed`, `lab_mismatch`, `verification_failed`, `project_not_verified`, `invalid_contract`,
`contract_download_failed`, `owner_field_required`, `identity_name_taken`, `anonymous_identity`,
`invalid_login_operation`, `invalid_test_operation`, `no_test_operation`, `credential_unreadable`, `resource_taken`,
`nothing_to_discover`, `unknown_modules`, `risk_confirmation_required`, `run_active`, `run_finished`,
`run_not_finished`, `run_not_completed`, `invalid_transition`, `export_too_large`, `package_invalid_target`.

## 9. Lo que se tomó de hindama

Revisión de [sus pendientes del backend para el frontend](https://github.com/The-Tito/hindama-docs) (v1.10):

| Pendiente de hindama | En Kotaro |
|---|---|
| A1 · estadísticas del admin | `getAdminStats` (métricas anónimas) |
| A2 · bitácora | `listAuditLog`, leída por una función de la BD que repite la comprobación de admin |
| A3 · baja de cuenta | `deleteAccount` (fase 2) |
| A4 · exportar a Excel | `exportFindings` y el reporte en `.xlsx`, sin fórmulas |
| A5/A6 · MFA y acceso de admins | TOTP propio (fase 2); `/admin/*` exige la sesión con el segundo factor |
| A8 · versión pública de los términos | `getTerms` |
| B1 · `mfa_enabled` y «miembro desde» | `getMe.mfa_enabled` y `getMe.created_at` |
| B12 · recursos sin borrar | `getRun.created_resources.failed_items` |
| B21 · títulos repetidos | Agrupar por `finding_type` (+ `rule`), documentado aquí |
| D2 · respuestas cerradas | Contrato cerrado; el cliente tolera campos y valores nuevos (§1) |
| ADR-016 · contrato primero con verificación automática | Contrato generado del código, validado operación por operación en las pruebas y con Schemathesis |

## 10. Cómo se comprueba el contrato

- `tests/test_contract.py`: rutas de Flask = rutas del contrato; el YAML publicado está al día; un flujo llama a **todas** las operaciones y valida cada respuesta JSON contra su esquema.
- `scripts/plataforma/schemathesis.sh`: Schemathesis contra la API en marcha (peticiones válidas, en el límite y basura): nunca 5xx, y código, tipo y cuerpo siempre los del contrato. Última corrida: 2 733 casos, 0 fallos. Avisos esperados: tres operaciones validan más de lo que un esquema puede expresar (`createProject`: el host debe ser público o de laboratorio; `createIdentity`: la credencial depende de `auth_type`; `updateOperations`: los ids deben existir), y el límite del gateway responde 429 a parte de las peticiones. Al correrla, Schemathesis encontró que los errores del gateway en rutas terminadas en `.json` salían como `application/json`: corregido (`types { }` en `nginx/platform.conf`).
- `scripts/plataforma/contract-client.py`: un cliente que se construye **solo** del contrato (`operationId` → ruta y método) completa el flujo entero contra el laboratorio.
