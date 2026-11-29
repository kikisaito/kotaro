# Modelo de datos de la plataforma

- **Versión**: 1.0 · **Fecha**: 2026-11-28 · **Estado**: aprobado (R1–R5) e implementado en las migraciones 0002–0005 de `plataforma/migrations/` (fase 1 de [`PLAN-plataforma.md`](../../PLAN-plataforma.md)). Cada regla de la sección 5 tiene su prueba en `plataforma/tests/test_db_model.py`
- **Base**: el modelo de hindama ([`02-datos/modelo.md`](https://github.com/The-Tito/hindama-docs/blob/HEAD/02-datos/modelo.md)), adaptado a lo que ya existe en Kotaro. Las diferencias están marcadas con **[Kotaro]**.

Define las tablas de `kotaro_platform` (esquema `platform`), cómo se relacionan, sus estados y las reglas que **garantiza la propia base de datos**. Es un modelo lógico: tipos exactos, índices secundarios y valores por defecto se fijan en las migraciones. Si una migración contradice este documento, se corrige uno de los dos en el mismo commit.

## 1. Decisiones de base

| Decisión | Resumen |
|---|---|
| Identificadores | UUID v4 (`gen_random_uuid()`) como llave primaria y en las URLs. Las ejecuciones y las versiones del contrato llevan además un `number` consecutivo por proyecto ("Ejecución 3"). La bitácora usa `bigint` |
| Aislamiento por dueño | FK compuestas con `project_id` en cada tabla hija + RLS por el usuario de la petición (`app.user_id`), como en el laboratorio |
| Catálogos | Estados, módulos y demás listas cerradas como `text` + `CHECK`, no `ENUM`: agregar un valor es una migración trivial. **[Kotaro]** El laboratorio usa `ENUM`; aquí se cambia por esa razón |
| Cuentas **[Kotaro]** | Autenticación propia (sin Cognito): la BD guarda el hash argon2id, el MFA y las sesiones, con las mismas reglas que el laboratorio |
| Una sola bitácora **[Kotaro]** | `security_events` registra tanto la seguridad de las cuentas como las acciones sensibles de la plataforma (en hindama son dos tablas). Inmutable, retención de 180 días, copiada al SIEM |
| Catálogo de hallazgos **[Kotaro]** | `finding_types` es una tabla con la recomendación de cada tipo; los hallazgos la referencian por FK |
| Fechas | `timestamptz`, siempre en UTC |

## 2. Diagrama entidad-relación

Todas las tablas del bloque del proyecto llevan `project_id` (sección 5.1). `security_events`, `finding_metrics` y `daily_metrics` no tienen FK a propósito (sección 7).

```mermaid
erDiagram
    users ||--o{ refresh_tokens : "sesiones"
    users ||--o{ projects : "es dueño de"
    projects ||--o{ contract_versions : "versiones"
    projects ||--o{ operations : "declara"
    contract_versions ||--o{ operation_versions : "contiene"
    operations ||--o{ operation_versions : "aparece en"
    projects ||--|{ identities : "prueba como"
    identities ||--o{ resources : "es dueña de"
    operations |o--o{ identities : "es login de"
    projects ||--o{ runs : "ejecuta (y encola)"
    runs ||--o{ results : "evalúa (matriz)"
    runs ||--o{ created_resources : "crea"
    projects ||--o{ findings : "acumula"
    finding_types ||--o{ findings : "clasifica"
    findings ||--|{ finding_occurrences : "detectado en"
    runs ||--o{ finding_occurrences : "detecta"
    findings ||--|{ finding_events : "historial"
    runs ||--o{ protection_packages : "base de"
```

## 3. Entidades

### 3.1 Cuentas **[Kotaro]**

**`users`** — Usuario de la plataforma: `analyst` (audita sus APIs) o `admin` (opera la plataforma). Mismas columnas y reglas que `kotaro.users` del laboratorio: `username` y `email` (`citext`, únicos), `password_hash` (argon2id, `CHECK`), `role`, `failed_login_count`, `locked_until`, `password_changed_at`, `sessions_valid_after`, columnas de MFA. Además:

| Campo | Notas |
|---|---|
| `role` | `analyst` / `admin`. El admin **siempre** tiene MFA (trigger, como en el laboratorio) y se crea solo como `platform_owner` |
| `terms_accepted_at`, `terms_version` | Términos de uso responsable: obligatorios antes del primer proyecto (trigger en `projects`) |

**`refresh_tokens`** — Igual que en el laboratorio: hash, familia, un token vivo por familia, rotación con detección de reuso y **contención automática** (ADR-014).

**`security_events`** — La bitácora (sección 3.6).

### 3.2 Proyecto

**`projects`** — Una API del usuario.

| Campo | Notas |
|---|---|
| `owner_id` | → `users`, `ON DELETE CASCADE`. Base del aislamiento |
| `name`, `description` | 100 y 500 caracteres (`CHECK`) |
| `base_url`, `host` | `host` lo extrae la app (minúsculas, IDNA, sin puerto por defecto) y se guarda aparte para que la BD pueda compararlo |
| `verification_code` | Aleatorio y único. No es secreto: el usuario lo publica |
| `verification_status` | `pending` / `verified` |
| `verification_method`, `verified_at`, `verified_host` | `file` / `dns` / `lab` **[Kotaro]**. `verified_host` es el único host que la guardia SSRF deja pasar (ADR-016) |
| `is_lab` **[Kotaro]** | El proyecto apunta a un destino del laboratorio. Solo lo crea la API con el modo laboratorio activo; el worker se niega a ejecutarlo si el modo está apagado |

"Concluido" y el número de hallazgos abiertos **no se guardan**: se calculan (4.4).

### 3.3 Contrato y política

**`contract_versions`** — Cada importación del OpenAPI. Inmutable. `number` (único por proyecto), `document` (el original, ≤ 5 MB), `source` (`file` / `url`), `source_url`, `format`, `openapi_version`, `sha256`, `warnings`.

**`operations`** — Una operación **a nivel proyecto**, estable por `(method, normalized_path)` (la ruta con cada parámetro sustituido por `{}`). Sobrevive a nuevas versiones del contrato; por eso aquí viven la política y los parámetros de recurso.

| Campo | Notas |
|---|---|
| `suggested_policy`, `policy` | Plantillas: `public`, `authenticated`, `owner_only`, `owner_or_admin`, `admin_only`. `policy` es nula hasta que el usuario la confirma: el motor solo usa operaciones con política confirmada |
| `owner_field` | Obligatorio en `owner_only` y `owner_or_admin` (`CHECK`) |
| `resource_parameters` | Qué parámetros de ruta identifican un recurso y de qué tipo |
| `confirmed_at`, `modified_at`, `modified_by` | Quién y cuándo |
| `retired_at` | Una importación ya no la incluye; se limpia si reaparece |

**`operation_versions`** — El detalle de una operación en una versión concreta (ruta original, parámetros, esquemas, seguridad declarada). Llave `(contract_version_id, operation_id)`.

### 3.4 Identidades y recursos

**`identities`** — Cuenta de prueba en la API del usuario.

| Campo | Notas |
|---|---|
| `name` | Único entre las no borradas del proyecto |
| `role`, `role_label` | `admin` / `user` / `other` (lo usan los módulos de autorización); etiqueta libre |
| `auth_type` | `none` / `login` / `bearer` / `cookie` / `header` |
| `encrypted_credential`, `key_version` | AES-256-GCM con el `id` de la identidad como AAD (`crypto.py` del laboratorio). Presente si y solo si `auth_type <> 'none'` (`CHECK`) |
| `credential_suffix` | Los últimos 4 caracteres: lo único que se muestra |
| `field_name`, `login_operation_id` | Nombre de la cookie o cabecera; operación de login para `login` automático |
| `status`, `last_tested_at`, `last_test_status_code` | `active` / `expired_credential` |
| `deleted_at` | Borrado lógico (7.1) |

La **identidad anónima** es una fila real con `auth_type = none`, creada con el proyecto: una por proyecto, sin credencial y no se puede borrar.

**`resources`** — Un objeto de la API que pertenece a una identidad: `identity_id`, `resource_type`, `value`, `source` (`discovered` / `manual`). Único `(project_id, resource_type, value)`: un objeto tiene un solo dueño.

### 3.5 Ejecuciones, resultados y hallazgos

**`runs`** — Una ejecución. **[Kotaro]** Es también la **cola** del motor (ADR-017).

| Campo | Notas |
|---|---|
| `number`, `contract_version_id`, `source_run_id` | Consecutivo por proyecto; versión usada; ejecución que repite |
| `status`, `end_reason` | 4.2 |
| `config` | Módulos, límites y confirmaciones de riesgo validados. Repetir es copiar este campo |
| `created_by` | → `users` |
| `claimed_by`, `started_at`, `heartbeat_at`, `cancel_requested_at`, `finished_at` | Para la cola, el latido y la cancelación |
| `requests_sent`, `current_module`, `cells_planned`, `cells_evaluated` | Progreso para el SSE |

**`results`** — Una celda evaluada `(run, module, operation, identity, variant)`: la matriz y el registro de cobertura. `variant` distingue varias comprobaciones del mismo módulo sobre la misma operación e identidad (las cuatro de configuración, un parámetro por celda en inyección SQL; migración 0008). `expected`, `observed`, `verdict` (`pass` / `fail` / `skipped` / `error`). Único con `NULLS NOT DISTINCT` (`operation_id` es nulo en las comprobaciones de toda la API). El motor escribe la celda **al terminarla**.

**`created_resources`** — Lo que el motor creó en la API del usuario y debe borrar. Se anota **antes** de crearlo. `location`, `status` (`pending` / `deleted` / `failed`), `attempts`.

**`finding_types`** **[Kotaro]** — Catálogo, sembrado por migración.

| Campo | Notas |
|---|---|
| `code` (PK) | `module.falla[.calificador]`, por ejemplo `configuration.missing_header.hsts` |
| `module`, `owasp_category`, `cwe`, `default_severity`, `title` | Clasificación |
| `recommendation` | La recomendación de hardening, en Markdown: qué está mal, por qué importa y cómo corregirlo |
| `reference_links` | Enlaces (OWASP, CWE, ADRs de Kotaro como ejemplo) |
| `gateway_mitigation` | Código de la mitigación que activa el paquete de protección (por ejemplo, `rate_limit_route`), o nulo si solo se corrige en el código |

**`findings`** — Una falla **lógica**, que vive a lo largo de las ejecuciones (ADR-018).

| Campo | Notas |
|---|---|
| `module`, `finding_type`, `rule`, `operation_id`, `identity_id` | La **huella**: única `(project_id, module, finding_type, rule, operation_id, identity_id) NULLS NOT DISTINCT`. `finding_type` → `finding_types`. `rule` es la regla del escáner (`zap:10021`, `nuclei:<plantilla>`), vacía en los módulos propios (migración 0009)
| `cell_variant` | La comprobación de la celda que lo detectó (`headers`, un parámetro…): solo se resuelve si esa misma celda se vuelve a evaluar. Para ZAP y Nuclei cubre la celda del escaneo entero |
| `severity`, `title` | De la ocurrencia más reciente |
| `status` | 4.3 |
| `dismissal_reason`, `justification` | Solo en `accepted`: `accepted_risk` / `false_positive` y justificación obligatoria (`CHECK`) |
| `resolution_reason` | En `resolved`: `not_detected` / `identity_deleted` / `operation_retired` |
| `first_run_id`, `last_run_id`, `detected_at`, `resolved_at`, `metric_id` | Historial y métrica |

**`finding_occurrences`** — Una detección en una ejecución, con su evidencia **ya enmascarada y truncada** (≤ 10 KB). Llave `(finding_id, run_id)`.

**`finding_events`** — Cada cambio de estado. Solo inserción. `from_status`, `to_status`, `reason`, `run_id` o `user_id`, `justification`.

**`protection_packages`** **[Kotaro]** — Un paquete de protección generado (ADR-019): `run_id` (ejecución completada de la que salió), `finding_ids` cubiertos, `mitigations`, `sha256`, `created_by`. El `.zip` se genera bajo demanda a partir de esta fila: no se guarda el archivo.

### 3.6 Bitácora y métricas

**`security_events`** **[Kotaro]** — Una sola bitácora, inmutable, para las cuentas y para la plataforma.

| Campo | Notas |
|---|---|
| `id`, `created_at`, `event_type` | `bigint`; catálogo con `CHECK`: los del laboratorio (`login_failed`, `token_reuse`…) más los de la plataforma: `project_created`, `project_verified`, `verification_lost`, `project_deleted`, `identity_created`, `identity_deleted`, `run_started`, `run_cancelled`, `risk_accepted`, `destination_blocked`, `package_generated`, `account_deleted` |
| `user_id`, `project_id` | UUID **sin FK**: sobreviven al borrado de lo que señalan |
| `ip`, `path` | Como en el laboratorio |
| `host_hmac` | HMAC-SHA256 del host en las acciones sobre un proyecto y en los bloqueos: permite investigar un abuso sin guardar el host en claro |
| `detail` | Módulos, límites, motivo de un bloqueo. **Nunca** credenciales, justificaciones ni texto libre del usuario. ≤ 4 KB |

**`finding_metrics`** y **`daily_metrics`** — Métricas anónimas para el panel del administrador, sin usuario, proyecto ni host, escritas en el momento del hecho (semana, módulo, OWASP, CWE, severidad, días hasta resolver, regresiones; y contadores diarios).

## 4. Estados

### 4.1 Verificación del proyecto

```mermaid
stateDiagram-v2
    [*] --> pending: se crea el proyecto
    pending --> verified: código encontrado en el host (o proyecto de laboratorio)
    verified --> pending: cambia el host de la URL base
    verified --> pending: el código ya no está publicado al iniciar una ejecución
```

Garantías: `CHECK (verification_status <> 'verified' OR (verified_host = host AND verified_at IS NOT NULL))`, y un trigger que devuelve el proyecto a `pending` si cambia `host`. **[Kotaro]** `verification_method = 'lab'` solo si `is_lab`, y viceversa.

### 4.2 Ejecución

```mermaid
stateDiagram-v2
    [*] --> queued: el usuario ejecuta
    queued --> running: el worker la toma (SKIP LOCKED)
    queued --> cancelled: el usuario cancela
    queued --> failed: perdida en la cola más de 10 min
    running --> completed: terminó o alcanzó un límite
    running --> cancelled: el usuario cancela o la verificación ya no vale
    running --> failed: latido vencido o error del motor
```

| Estado final | `end_reason` |
|---|---|
| `completed` | `normal`, `limit_reached` |
| `cancelled` | `cancelled_by_user`, `verification_invalid` |
| `failed` | `worker_lost`, `lost_in_queue`, `error` |

Garantías: índice único parcial `(project_id) WHERE status IN ('queued', 'running')`; `end_reason` nulo en los estados activos, no nulo y coherente en los finales (`CHECK`); trigger de transiciones válidas.

### 4.3 Hallazgo

```mermaid
stateDiagram-v2
    [*] --> new: se detecta por primera vez
    new --> persistent: se detecta de nuevo
    persistent --> persistent: se detecta de nuevo
    regression --> persistent: se detecta de nuevo
    new --> resolved: se evaluó y no se detectó
    persistent --> resolved: se evaluó y no se detectó
    regression --> resolved: se evaluó y no se detectó
    resolved --> regression: se detecta otra vez
    new --> accepted: el usuario lo acepta
    persistent --> accepted: el usuario lo acepta
    regression --> accepted: el usuario lo acepta
    accepted --> persistent: el usuario revierte
```

- **Abiertos**: `new`, `persistent`, `regression`. **Cerrados**: `resolved`, `accepted`.
- "Se evaluó" = la ejecución tiene la celda `(module, operation, identity)` en `results` con `pass` o `fail`. Lo no evaluado conserva su estado.
- Un hallazgo `accepted` que se vuelve a detectar **sigue** aceptado.
- **[Kotaro]** Las transiciones válidas las comprueba un trigger.

### 4.4 Proyecto concluido (calculado)

Al menos una ejecución `completed` y ningún hallazgo abierto. Se calcula; no se guarda.

## 5. Reglas que garantiza la base de datos

### 5.1 Aislamiento por dueño

Tres capas:
1. **La API**: toda consulta parte del proyecto del usuario; lo ajeno responde 404.
2. **RLS**: aunque una consulta olvide el filtro, PostgreSQL no devuelve ni acepta filas ajenas. La API fija `app.user_id` con `set_config(…, true)` en cada transacción; sin la variable no se ve nada (falla cerrado).
   - `projects`: `owner_id = app.user_id`. Tablas hijas: `EXISTS` sobre `projects`, que ya está filtrada. `USING` y `WITH CHECK` iguales: tampoco se puede **escribir** en un proyecto ajeno.
   - El **admin** no es dueño de nada: RLS le devuelve vacío cualquier tabla de proyecto.
   - `platform_worker` tiene políticas permisivas (procesa ejecuciones de todos), limitadas por sus privilegios (5.3) y por las FK compuestas.
3. **FK compuestas**: cada tabla hija tiene `UNIQUE (project_id, id)` y sus referencias son `(project_id, x_id) → x(project_id, id)`. PostgreSQL revisa las FK sin RLS, así que esta capa cierra las referencias cruzadas entre proyectos. Son `ON DELETE CASCADE` (migración 0007): con `NO ACTION`, PostgreSQL podía recorrer la cascada del proyecto en un orden que borraba una identidad antes que los resultados que la referencian, y el borrado fallaba (lo encontró la prueba en vivo de la fase 6). Es seguro porque esas filas solo se borran físicamente en la cascada del proyecto. Las que apuntan a `users` desde dentro de un proyecto son `DEFERRABLE INITIALLY DEFERRED` (lección de hindama: si no, no se puede borrar una cuenta).

`users` y `refresh_tokens` **no** tienen RLS (como en el laboratorio): el login busca al usuario antes de saber quién es. Se protegen con privilegios por columna.

### 5.2 Tabla de reglas

| Regla | Mecanismo |
|---|---|
| Solo el dueño ve y modifica su proyecto | RLS + FK compuestas |
| El admin no ve contenido de proyectos | RLS: no es dueño de nada |
| Sin términos aceptados no hay proyectos | Trigger en `projects` |
| Verificado implica host verificado igual al actual | `CHECK` + trigger en `projects` |
| Una ejecución activa por proyecto | Índice único parcial en `runs` |
| Transiciones válidas de ejecuciones y hallazgos | Triggers |
| Un hallazgo por huella; una celda por ejecución, módulo, operación e identidad | Únicos `NULLS NOT DISTINCT` |
| Solo tipos de hallazgo del catálogo | FK a `finding_types` |
| Aceptar un riesgo exige motivo y justificación | `CHECK` en `findings` |
| Plantilla de propiedad exige campo de dueño | `CHECK` en `operations` |
| Una sola identidad anónima, sin credencial y que no se borra | Índice único parcial + `CHECK` |
| Credencial presente si y solo si `auth_type <> 'none'` | `CHECK` |
| Borrar un proyecto borra todo su contenido | `ON DELETE CASCADE` desde `projects` |
| La bitácora y el historial de hallazgos no se modifican | Triggers de solo inserción; purga solo por retención (como el laboratorio) |
| Un admin siempre tiene MFA; nunca queda el sistema sin admins | Triggers del laboratorio |

### 5.3 Privilegios por rol

| Rol | Privilegios |
|---|---|
| `platform_owner` | Dueño del esquema. Migraciones y el alta de admins |
| `platform_app` | DML por columna en las tablas de la app, con RLS. Sin escribir `users.role`. `finding_events` y `security_events`: solo `INSERT` (y `SELECT` de `finding_events`). `finding_types`: solo lectura. Sin DDL |
| `platform_worker` | Lectura de la configuración del proyecto. `runs`: `SELECT` y `UPDATE` de columnas de estado y progreso, **sin `INSERT`** (la API crea la ejecución). `results`, `finding_occurrences`, `finding_events`: `INSERT`. `findings`, `created_resources`: `INSERT` y `UPDATE`, sin `DELETE`. `projects`: `UPDATE` solo de las columnas de verificación. `identities`: `UPDATE` solo de `status`. **Sin acceso a `users` ni a `refresh_tokens`** |
| `platform_backup`, `platform_siem` | Cuando lleguen los respaldos y el SIEM de la plataforma, como en el laboratorio |

## 6. Asignación de estados de los hallazgos

1. **Al terminar cada celda**, en la misma transacción que su fila de `results`: por cada falla detectada, se busca la huella. Si no existe → `new` (y su métrica); si está abierta → `persistent`; si está `resolved` → `regression`; si está `accepted` → no cambia. Siempre se agrega una ocurrencia.
2. **Al cerrar la ejecución**, en la misma transacción que su estado final: cada hallazgo **abierto** no detectado cuya celda existe en `results` con `pass` o `fail` → `resolved` (`not_detected`). Lo no evaluado no cambia.
3. Cada cambio inserta un `finding_events`.

Vale también para ejecuciones canceladas o fallidas, en lo que alcanzaron a evaluar.

## 7. Borrado y retención

| Dato | Al eliminarlo |
|---|---|
| Proyecto | Borrado físico en cascada de todo su contenido. Sus métricas quedan, sin vínculo |
| Identidad | Borrado **lógico**: se borran la credencial y el sufijo, se llena `deleted_at`, sus recursos se borran y sus hallazgos abiertos pasan a `resolved` (`identity_deleted`) |
| Operación retirada | `retired_at`; sus hallazgos abiertos pasan a `resolved` (`operation_retired`) |
| Cuenta | Borra al usuario y, en cascada, sus proyectos. Queda la bitácora durante su retención y las métricas anónimas |
| Bitácora | 180 días; purga controlada y auditada (como `purge_security_events` del laboratorio) |
| Métricas | Sin límite: son anónimas |

## 8. Lo que la base de datos no puede garantizar

Dependen de la aplicación y tendrán pruebas propias:
- Que `host` sea el host real de `base_url`.
- El **enmascarado** de la evidencia y el **cifrado** de las credenciales (la BD solo ve `bytea`).
- Que el modo laboratorio esté activo al crear o ejecutar un proyecto `is_lab` (la BD no conoce la configuración).
- Fijar `app.user_id` en cada transacción (sin él, la BD falla cerrado, pero una prueba debe detectarlo).
- El esquema de `runs.config` (lo valida Pydantic).
- La estabilidad de los códigos de `finding_types`: si cambian, la huella cambia y el hallazgo aparece como nuevo.

## 9. Decisiones de la revisión (aprobadas el 2026-11-28)

| # | Pregunta | Propuesta |
|---|---|---|
| R1 | ¿Una sola bitácora (`security_events`) para cuentas y plataforma, o dos como en hindama? | **Una**: el SIEM ya sabe leerla, tiene la retención y la vigilancia de integridad; dos tablas duplicarían todo eso |
| R2 | ¿UUID v4 o v7? | **v4**: PostgreSQL lo genera solo; v7 solo mejora la localidad del índice, sin efecto a esta escala |
| R3 | ¿El catálogo de tipos de hallazgo con sus recomendaciones en la BD o en el código? | **En la BD**, sembrado por migración: los hallazgos lo referencian por FK y el reporte y el paquete lo leen de ahí |
| R4 | ¿Se guarda el `.zip` del paquete de protección? | **No**: se guarda su receta (ejecución, hallazgos, mitigaciones, sha256) y se regenera igual bajo demanda |
| R5 | Roles de usuario: `analyst` y `admin` | Sin un tercer rol (por ejemplo, equipos u organizaciones) en la v1 |
