# Validación de Kotaro contra el laboratorio

Resultado: **cumple** los criterios de la fase 11.

| Criterio | Umbral | Obtenido |
|---|---|---|
| Detección en VAmPI | ≥ 90% | 92.9% (13/14) |
| Críticos o altos en la endurecida | 0 | 0 |
| Dos ejecuciones seguidas, mismo resultado y cobertura | sí | VAmPI: sí, endurecida: sí |

## Fallas esperadas en VAmPI

| | Tipo | Operación | Origen |
|---|---|---|---|
| ✅ | `authentication.weak_token_secret` | (API) | VAmPI: JWT con secreto débil |
| ✅ | `authentication.no_auth_required` | GET /users/v1/_debug | VAmPI: exposición excesiva de datos (_debug) |
| ✅ | `function_access.admin_operation_allowed` | GET /users/v1/_debug | VAmPI: _debug sin autorización de admin |
| ✅ | `object_access.foreign_resource_read` | GET /books/v1/{} | VAmPI: BOLA en libros |
| ✅ | `sql_injection.error_based` | GET /users/v1/{} | VAmPI: inyección SQL en /users/v1/{username} |
| ❌ | `properties.mass_assignment` | POST /users/v1/register | VAmPI: mass assignment (admin en el registro) |
| ✅ | `resource_consumption.login_no_rate_limit` | (API) | VAmPI: sin límite en el login |
| ✅ | `resource_consumption.no_rate_limit` | (API) | VAmPI: sin límite de peticiones |
| ✅ | `resource_consumption.no_body_limit` | (API) | VAmPI: sin límite de cuerpo |
| ✅ | `configuration.no_tls` | (API) | Despliegue: HTTP sin TLS |
| ✅ | `configuration.missing_header.csp` | (API) | Despliegue: sin CSP |
| ✅ | `configuration.missing_header.content_type_options` | (API) | Despliegue: sin nosniff |
| ✅ | `configuration.missing_header.frame_options` | (API) | Despliegue: sin protección de frames |
| ✅ | `configuration.server_banner` | (API) | Despliegue: banner con versión |

Fuera del alcance a propósito:

- VAmPI: cambiar el correo o la contraseña de otro usuario (BOLA de escritura): Kotaro nunca modifica datos de otra identidad (object_access.foreign_resource_write no se prueba).
- VAmPI: enumeración de usuarios por el mensaje del login: Sin tipo en el catálogo todavía.
- VAmPI: ReDoS en la validación del correo: Una prueba de denegación de servicio contra la API del usuario no es aceptable.

## VAmPI (vulnerable)

| Ejecución | Estado | Segundos | Peticiones | Celdas pass/fail/skipped/error | Hallazgos |
|---|---|---|---|---|---|
| 1 | completed | 6 | 105 | 14/15/2/0 | 18 |
| 2 | completed | 6 | 105 | 14/15/2/0 | 18 |

Sin evaluar en la ejecución 1:

- properties/mass_assignment POST /books/v1 · Usuario 1: alta 200; la respuesta no muestra lo guardado
- properties/mass_assignment POST /users/v1/register · Anónima: alta 200; la respuesta no muestra lo guardado

Sin evaluar en la ejecución 2:

- properties/mass_assignment POST /books/v1 · Usuario 1: alta 200; la respuesta no muestra lo guardado
- properties/mass_assignment POST /users/v1/register · Anónima: alta 200; la respuesta no muestra lo guardado

Detectado (primera ejecución):

- [high] `authentication.no_auth_required` GET /users/v1/_debug · Anónima
- [high] `authentication.no_auth_required` GET /users/v1/{} · Anónima
- [critical] `authentication.weak_token_secret` (API) · Usuario 1
- [critical] `authentication.weak_token_secret` (API) · Usuario 2
- [low] `configuration.missing_header.content_type_options` (API) · Anónima
- [low] `configuration.missing_header.csp` (API) · Anónima
- [low] `configuration.missing_header.frame_options` (API) · Anónima
- [high] `configuration.no_tls` (API) · Anónima
- [info] `configuration.server_banner` (API) · Anónima
- [critical] `function_access.admin_operation_allowed` GET /users/v1/_debug · Anónima
- [critical] `function_access.admin_operation_allowed` GET /users/v1/_debug · Usuario 1
- [critical] `function_access.admin_operation_allowed` GET /users/v1/_debug · Usuario 2
- [high] `object_access.foreign_resource_read` GET /books/v1/{} · Usuario 1
- [high] `object_access.foreign_resource_read` GET /books/v1/{} · Usuario 2
- [high] `resource_consumption.login_no_rate_limit` (API) · Anónima
- [medium] `resource_consumption.no_body_limit` POST /users/v1/register · Anónima
- [medium] `resource_consumption.no_rate_limit` GET / · Anónima
- [critical] `sql_injection.error_based` GET /users/v1/{} · Usuario 1

## API endurecida

| Ejecución | Estado | Segundos | Peticiones | Celdas pass/fail/skipped/error | Hallazgos |
|---|---|---|---|---|---|
| 1 | completed | 7 | 104 | 30/0/1/0 | 0 |
| 2 | completed | 6 | 104 | 30/0/1/0 | 0 |

Sin evaluar en la ejecución 1:

- properties/mass_assignment POST /users/v1/register · Anónima: la API rechaza el alta incluso sin campos protegidos (422)

Sin evaluar en la ejecución 2:

- properties/mass_assignment POST /users/v1/register · Anónima: la API rechaza el alta incluso sin campos protegidos (422)

Detectado (primera ejecución):

- Nada.
