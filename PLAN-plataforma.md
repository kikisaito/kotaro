# Plan v2: Kotaro, plataforma de auditoría y hardening de APIs

> **Objetivo principal**: que cualquier persona pueda registrar **su** API en Kotaro, auditarla y recibir **hallazgos con recomendaciones de hardening** y un **paquete de protección** (gateway y SIEM) listo para desplegar. El backend se termina primero; el frontend empieza cuando el contrato de la API esté cerrado (fase 12).
>
> El plan anterior ([`PLAN.md`](PLAN.md), fases 0–6, y las prioridades 1–7 de [`docs/cumplimiento.md`](docs/cumplimiento.md)) está **completo**. Lo que se construyó ahí se reutiliza aquí (sección 2).

## 1. Decisiones de alcance (2026-11-28)

| # | Decisión | Elegida | Consecuencia |
|---|---|---|---|
| D1 | Qué APIs se pueden auditar | **Públicas con propiedad verificada + modo laboratorio** | Antes de enviar una sola petición, el usuario prueba que controla el host (archivo en `/.well-known/` o registro DNS TXT). Toda petición saliente pasa por una guardia SSRF. El modo laboratorio, solo en desarrollo, permite destinos de la red Docker local (VAmPI y la API endurecida) |
| D2 | Cómo prueba el motor | **Híbrido** | Módulos propios en Python guiados por el contrato, las identidades y la política (BOLA, BFLA, etc., lo que los escáneres no ven) + ZAP y Nuclei como complemento, aislados detrás de un proxy de salida |
| D3 | Cómo ayuda a proteger | **Recomendaciones + paquete** | Cada hallazgo trae su recomendación. Kotaro genera un paquete descargable (nginx.conf endurecido, compose del SIEM, reglas de alerta) adaptado a la API auditada. Kotaro **no** modifica ni intermedia el tráfico del usuario |
| D4 | Stack del backend | **Flask + PostgreSQL** | Se reutilizan la autenticación, los roles de BD, RLS, la bitácora, el SIEM, el CI y las pruebas. El motor corre en un worker aparte |

**Fuera de alcance (v1)**: Kotaro como proxy en vivo; análisis de código fuente subido por el usuario (Semgrep); despliegue en la nube; verificación por correo electrónico (no hay servidor de correo); capa de IA.

## 2. Qué se reutiliza, qué se rescata y qué se descarta

### 2.1 De Kotaro (lo ya construido)

| Pieza | Uso en la plataforma |
|---|---|
| Autenticación: argon2id, JWT de 15 min, refresh rotatorio con contención automática, MFA TOTP, bloqueo progresivo, rate limiting | Las cuentas de los **usuarios de la plataforma**. Se lleva tal cual |
| Roles de BD por columna, RLS, triggers, bitácora inmutable con retención, rol del SIEM | El patrón para el esquema nuevo: aislamiento por dueño del proyecto |
| Cifrado AES-256-GCM con AAD | Las **credenciales de las identidades** de prueba (contraseñas y tokens de la API del usuario) |
| Nginx, SIEM (Vector, Loki, Alertmanager), respaldos 3-2-1, CI de 6 jobs, `scripts/ir/` | Protegen y operan **la propia plataforma**. Además, son la **plantilla** del paquete de protección que se entrega al usuario (D3) |
| Colección de Newman, k6, ZAP, Nuclei | Su lógica pasa a los módulos del motor (Newman → módulos de autorización; k6 de fuerza bruta → consumo de recursos). ZAP y Nuclei se integran como escáneres |
| VAmPI y la API endurecida | El **laboratorio de validación**: el motor debe detectar las fallas de VAmPI y no dar falsos positivos graves en la endurecida (fase 11) |
| Políticas, plan de respuesta a incidentes, STRIDE, ADRs | Se extienden a la plataforma (nuevas amenazas: SSRF, abuso de la plataforma para atacar a terceros, fuga de credenciales de las identidades) |

### 2.2 De hindama ([backend](https://github.com/The-Tito/hindama-backend), [docs](https://github.com/The-Tito/hindama-docs))

Hindama es una plataforma con el mismo propósito, bien especificada. Se rescata su **modelo de dominio y sus decisiones de seguridad**, no su infraestructura.

| Se rescata | Origen | Adaptación |
|---|---|---|
| Flujo del producto: proyecto → verificación de propiedad → contrato → identidades → recursos → política → ejecución → hallazgos → re-testeo → conclusión | Requerimientos F-02 a F-11 | Igual |
| Verificación de propiedad por archivo `/.well-known/` o DNS TXT, re-verificada antes de cada ejecución; se pierde al cambiar el host | RF-17 a RF-21, RF-13 | Más el modo laboratorio (D1) |
| Guardia SSRF: un único cliente HTTP, host exacto verificado, rechazo de IPs privadas, loopback, enlace local y metadatos, **conexión fijada a la IP validada**, redirecciones validadas, tiempos y tamaños máximos | ADR-008 | Igual. Para ZAP y Nuclei, que abren sus propias conexiones, un **proxy de salida** que aplica las mismas reglas |
| Importación de OpenAPI 3.0/3.1 (archivo o URL), `$ref` internos, operaciones estables por `(método, ruta normalizada)`, versiones del contrato y diferencias | RF-22 a RF-27, modelo 3.2 | Igual |
| Identidades (anónima, login automático, bearer, cookie, cabecera) con credencial cifrada y enmascarada | RF-28 a RF-34, ADR-007 | Con nuestro `crypto.py` |
| Recursos por identidad (descubrimiento con GET de listado + manual) | RF-35 a RF-38 | Igual |
| Política por operación con 5 plantillas sugeridas y confirmadas | RF-39 a RF-43 | Igual |
| Ejecuciones con límites (rps, concurrencia, total, duración), progreso en vivo, cancelación en < 5 s, una activa por proyecto, solo lectura por defecto, limpieza de recursos creados | RF-44 a RF-53 | Cola en PostgreSQL en lugar de Redis (sección 4) |
| 7 módulos de prueba con OWASP y CWE | RF-54 a RF-62 | Más ZAP y Nuclei (D2) |
| Seguimiento de hallazgos por **huella y cobertura**: un hallazgo solo se resuelve si la ejecución volvió a evaluar esa celda; estados nuevo / persistente / resuelto / regresión / riesgo aceptado | ADR-014 | Igual |
| Matriz identidad × operación | RF-64 | Igual |
| Aislamiento por dueño en el esquema: FK compuestas con `project_id` + RLS | ADR-013 | Con nuestro patrón de RLS |
| Bitácora con el host en HMAC, métricas anónimas que sobreviven a los borrados, retención | ADR-015, RF-81 a RF-90 | Con nuestra bitácora y su retención |
| Términos de uso responsable antes del primer proyecto | RF-16 | Igual |
| Contrato primero: OpenAPI de la plataforma escrito y verificado automáticamente (Schemathesis) | ADR-016 | Para el traspaso al frontend (fase 12) |
| Catálogo del laboratorio (fallas esperadas por API) y métricas de detección | `05-pruebas/catalogo-laboratorio.md` | Con VAmPI y nuestra API endurecida |
| Lecciones de su frontend sobre lo que faltaba en el backend | `06-frontend/pendientes-backend-para-frontend.md` | Se revisa en la fase 12 para no repetirlas |

| Se descarta | Por qué |
|---|---|
| Amazon Cognito, AWS, Terraform | Ya tenemos autenticación propia, probada y con MFA. El despliegue en la nube está fuera de alcance |
| FastAPI y Redis | D4: Flask. La cola va en PostgreSQL, sin otro servicio |
| Next.js como BFF con cookie cifrada | Lo decide el frontend (sección 9) |

## 3. Arquitectura

```
 Usuario ──▶ (frontend, fase 13) ──▶ Nginx :9443 ──▶ API de la plataforma (Flask) ──▶ platform-db
                                                         │  encola                     ▲   │
                                                         ▼                             │   ▼
                                               Worker del motor ──────── escribe ──────┘  SIEM
                                                 │  módulos propios         (resultados,
                                                 │  (cliente safe_http)      hallazgos)
                                                 ▼
                          ┌──────────── red "egress" ─────────────┐
                          │ Proxy de salida (mismas reglas SSRF)  │──▶ API del usuario (host verificado)
                          │ ZAP (daemon) · Nuclei                 │
                          └───────────────────────────────────────┘
 Modo laboratorio: la red "lab" con VAmPI y la API endurecida (solo con KOTARO_LAB_MODE=1)
```

- **API de la plataforma**: Flask + Gunicorn, como la actual. No envía peticiones a APIs de usuarios, salvo la verificación de propiedad y la descarga del contrato, siempre por `safe_http`.
- **Worker del motor**: proceso aparte con la misma imagen. Toma trabajos de la cola (`SELECT … FOR UPDATE SKIP LOCKED`), ejecuta los módulos con un limitador por ejecución, escribe cada celda al terminarla y atiende la cancelación. Límite de memoria propio.
- **Escáneres**: ZAP en modo daemon (controlado por su API) y Nuclei, en una red `egress` cuya única salida es el **proxy de salida**, que solo deja pasar el host verificado de la ejecución en curso.
- **Progreso en vivo**: SSE desde la API, leyendo el progreso que el worker guarda en `runs` (`LISTEN/NOTIFY` de PostgreSQL para no consultar en bucle).
- **El laboratorio** queda en el mismo repo y en el CI: es lo que mide si el motor funciona.

## 4. Modelo de datos

Base de datos nueva, `kotaro_platform`, en **su propia instancia** de PostgreSQL (`platform-db`, [ADR-015](docs/adr/015-plataforma-de-auditoria.md)): el laboratorio es un blanco atacado a propósito y no debe compartir servidor con las credenciales de los usuarios. Roles propios: `platform_owner` (migraciones), `platform_app` (API), `platform_worker` (motor); `platform_backup` y `platform_siem` cuando lleguen los respaldos y el SIEM de la plataforma. La BD de laboratorio (`kotaro`) no cambia.

| Bloque | Tablas | Reglas que garantiza la BD |
|---|---|---|
| Cuentas | `users` (con `terms_accepted_at`), `refresh_tokens`, `security_events` | Lo que ya existe: argon2id, admin con MFA, contención del reuso, bitácora inmutable |
| Proyecto | `projects` (`base_url`, `host`, `verification_code`, `verification_status`, `verified_host`, `lab_target`) | `host` en minúsculas; al cambiar el host vuelve a `pending` (trigger); `lab_target` solo con modo laboratorio |
| Contrato | `contract_versions` (inmutable), `operations` (estable por método y ruta normalizada, con `policy`, `owner_field`, `resource_parameters`), `operation_versions` | Único `(project_id, method, normalized_path)`; `owner_field` obligatorio en plantillas de propiedad (`CHECK`) |
| Identidades | `identities` (`auth_type`, `encrypted_credential`, `credential_suffix`, `status`, borrado lógico), `resources` | Una anónima por proyecto que no se puede borrar; credencial cifrada; un recurso tiene un solo dueño |
| Ejecución | `runs` (también es la cola: `status`, `config`, límites, `heartbeat_at`, `cancel_requested_at`, progreso), `results` (la matriz), `created_resources` | Una ejecución activa por proyecto (índice único parcial); una celda por `(run, module, operation, identity)` |
| Hallazgos | `findings` (huella única), `finding_occurrences` (evidencia enmascarada, ≤ 10 KB), `finding_events` (solo inserción) | Transiciones de estado válidas; resolución solo con cobertura (función en la BD) |
| Recomendaciones | `finding_types` (catálogo: módulo, OWASP, CWE, severidad, título, **recomendación**, referencias, mitigación de gateway asociada) | Sembrado por migración; los hallazgos solo pueden usar tipos del catálogo (FK) |
| Protección | `protection_packages` (paquete generado: proyecto, ejecución base, hallazgos cubiertos, sha256) | Ligado a una ejecución completada |
| Métricas | `finding_metrics`, `daily_metrics` (anónimas, sin FK) | Sobreviven al borrado de proyectos y cuentas |

**Aislamiento**: cada tabla hija lleva `project_id` con FK compuesta, y RLS por el usuario de la petición (`app.user_id`). El administrador **no** ve el contenido de los proyectos (403), solo métricas anónimas. El worker usa un rol con RLS por ejecución.

El modelo se escribe primero como documento (`docs/plataforma/modelo-datos.md`) y se revisa antes de las migraciones.

## 5. El motor

| Módulo | Riesgo (OWASP 2023) | Qué hace | Requiere | Riesgo para la API |
|---|---|---|---|---|
| Autenticación | API2 | Operaciones protegidas que responden sin token, con token vacío, vencido o con firma alterada | Contrato | Bajo |
| Configuración | API8 | Cabeceras de seguridad, CORS permisivo con credenciales, errores con detalles internos, TLS | URL | Bajo |
| Acceso a objetos (BOLA) | API1 | Una identidad obtiene un recurso de otra en operaciones con política de propiedad | 2 identidades con recursos + política | Bajo (solo lectura) |
| Acceso a funciones (BFLA) | API5 | Una identidad sin rol de admin ejecuta una operación `admin_only` | Identidad normal y admin + política | Medio |
| Propiedades (BOPLA) | API3 | Campos no declarados en las respuestas; campos protegidos que la API acepta modificar (mass assignment) | Contrato + identidad | Medio (escribe solo en recursos propios) |
| Consumo de recursos | API4 | Sin límite de peticiones (ráfaga acotada), sin límite de tamaño de cuerpo, login sin freno (la prueba de k6) | Contrato | Medio |
| Inyección SQL | CWE-89 | Indicios en los parámetros declarados, solo con técnicas que no modifican datos | Contrato | Medio |
| ZAP (API scan) | Varias | Escaneo guiado por el contrato importado | Contrato | Medio |
| Nuclei | Varias | Plantillas de configuración y exposición (sin plantillas intrusivas) | URL | Bajo |

Reglas comunes (de hindama): módulos de riesgo medio desactivados por defecto, con confirmación en cada ejecución; límites por ejecución (5 rps por defecto y máximo 20, concurrencia ≤ 5, ≤ 5 000 peticiones, ≤ 30 min); solo lectura por defecto; orden crear → leer → modificar → borrar; limpieza de lo creado; credenciales enmascaradas en toda evidencia; `User-Agent` identificable.

**Recomendaciones**: cada tipo de hallazgo del catálogo tiene una recomendación concreta y, cuando aplica, la **mitigación de gateway** que el paquete de protección activará (por ejemplo, `consumption.no_rate_limit` → `limit_req` en esa ruta; `configuration.missing_header.hsts` → cabecera en Nginx). Lo que solo se puede arreglar en el código (BOLA, BFLA) se explica con el patrón de corrección y se remite a los ADRs de Kotaro como ejemplo.

## 6. API de la plataforma (v1)

| Recurso | Endpoints principales |
|---|---|
| Cuentas | `POST /auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `GET/DELETE /me`, `/mfa/*`, `POST /me/terms` |
| Proyectos | `GET/POST /projects`, `GET/PATCH/DELETE /projects/{id}`, `GET /projects/{id}/summary` |
| Verificación | `GET /projects/{id}/verification` (código e instrucciones), `POST /projects/{id}/verification/check` |
| Contrato | `POST /projects/{id}/contracts` (archivo o URL), `GET …/contracts`, `GET …/contracts/{n}/diff`, `GET …/operations` |
| Política | `PATCH /projects/{id}/operations/{op}` (plantilla, campo dueño), `PATCH …/operations` (en bloque) |
| Identidades | `GET/POST /projects/{id}/identities`, `PATCH/DELETE …/{identity}`, `POST …/{identity}/test` |
| Recursos | `GET/POST /projects/{id}/resources`, `POST …/resources/discover`, `PATCH/DELETE …/{resource}` |
| Ejecuciones | `POST /projects/{id}/runs` (módulos, límites, confirmaciones), `GET …/runs`, `GET …/runs/{n}`, `GET …/runs/{n}/events` (SSE), `POST …/runs/{n}/cancel`, `POST …/runs/{n}/repeat`, `GET …/runs/{n}/matrix` |
| Hallazgos | `GET /projects/{id}/findings` (filtros), `GET …/findings/{f}`, `POST …/findings/{f}/dismiss`, `POST …/findings/{f}/reopen` |
| Reportes y protección | `GET /projects/{id}/report` (JSON e imprimible), `GET …/findings.xlsx`, `POST /projects/{id}/protection-package`, `GET …/protection-package/{p}` (zip) |
| Administración | `GET /admin/metrics`, `GET /admin/audit-log` (sin contenido de proyectos) |

Errores en formato `application/problem+json` (RFC 9457), paginación por cursor, y cada endpoint documentado en `docs/plataforma/openapi.yaml`, que el CI verifica contra la implementación.

## 7. Fases

Cada fase termina con sus pruebas en verde, el CI en verde y su commit. ✅ = criterio de aceptación.

| Fase | Contenido | ✅ |
|---|---|---|
| ~~**0. Decisiones y esqueleto**~~ ✅ | ADRs 015–019. `plataforma/` (app Flask, worker, migraciones, BD con sus roles) y su gateway en `:9443`; el laboratorio queda en `hardened/` y `vulnerable/` sin moverse (ADR-015). STRIDE de la plataforma ([`docs/plataforma/amenazas.md`](docs/plataforma/amenazas.md)) | **Hecho**: el stack arranca con la plataforma; el CI corre las dos suites, Semgrep, pip-audit y Trivy sobre las dos |
| ~~**1. Base de datos**~~ ✅ | [Modelo de datos](docs/plataforma/modelo-datos.md) aprobado; migraciones 0002–0005 con las 19 tablas, RLS, FK compuestas, triggers de estado y el catálogo inicial de 24 tipos de hallazgo con su recomendación | **Hecho**: 46 pruebas de reglas de la BD (`test_db_model.py`) y de ida y vuelta de las migraciones |
| ~~**2. Cuentas**~~ ✅ | Autenticación del laboratorio en la plataforma (registro, login, refresh con contención, MFA), términos de uso, perfil, baja de cuenta y errores `application/problem+json`. Contrato en [`docs/plataforma/api.md`](docs/plataforma/api.md) | **Hecho**: 30 pruebas de cuentas; dos mejoras sobre el laboratorio (cortes de sesión exactos y MFA que corta los access tokens) |
| ~~**3. Proyectos y verificación**~~ ✅ | CRUD de proyectos, `safe_http` (guardia SSRF con la conexión fijada a la IP validada), verificación por archivo, DNS y laboratorio, salida a internet solo para la API. La re-verificación antes de cada ejecución pasa a la fase 6, con el worker | **Hecho**: 84 pruebas (SSRF, verificación, proyectos y una de lint que impide abrir conexiones fuera de `safe_http`); probado en vivo contra un dominio real |
| ~~**4. Contrato y política**~~ ✅ | Importación OpenAPI 3.0/3.1 (archivo y URL por `safe_http`) con lectura segura (sin alias YAML, solo `$ref` internos, tamaño y profundidad acotados), operaciones estables, versiones y diferencias, política sugerida y confirmada (una a una o en bloque) | **Hecho**: 100 % de las operaciones de VAmPI reconocidas, también en vivo por el gateway; 38 pruebas |
| ~~**5. Identidades y recursos**~~ ✅ | Identidades cifradas (5 tipos), prueba de credencial, login automático, recursos manuales y descubiertos (con los ambiguos aparte), `docker-compose.lab.yml` para auditar el laboratorio. La renovación del token durante una ejecución pasa a la fase 6 | **Hecho**: 26 pruebas contra una API falsa real; probado de punta a punta contra VAmPI (login automático y descubrimiento) |
| ~~**6. Ejecuciones**~~ ✅ | Cola en PostgreSQL (`SKIP LOCKED`), worker con su motor (límites de velocidad, total y duración; cancelación; latido; re-verificación; re-login ante un 401; limpieza de lo creado), reconciliación, API con progreso SSE, módulo piloto de configuración | **Hecho**: 24 pruebas con reloj simulado; en vivo, el módulo da `fail` en VAmPI y `pass` en la API endurecida. Encontró un fallo de la fase 1 (cascada) corregido en la migración 0007 |
| ~~**7. Módulos propios**~~ ✅ | Los 7 módulos (autenticación, configuración, BOLA, BFLA, propiedades, consumo de recursos, inyección SQL) con 21 tipos del catálogo; columna `variant` en `results` (migración 0008); un 401 por falta de permiso ya no vence la identidad | **Hecho**: 27 pruebas contra una API falsa vulnerable y otra segura; en vivo, VAmPI da 17 celdas en `fail` (secreto JWT débil, sin autenticación, BOLA, BFLA, inyección SQL, sin límites…) y la endurecida ninguna crítica ni alta: solo campos no declarados en el contrato de VAmPI (deriva de contrato, media) |
| ~~**8. Escáneres**~~ ✅ | Proxy de salida propio (`egress_proxy.py`: permisos por ejecución, mismas reglas que `safe_http`, límites y bitácora), ZAP 2.17 y un runner de Nuclei v3.11 en la red `scannernet` (sin salida ni DNS externo), módulos `zap` y `nuclei` con su normalización a `zap.alert` / `nuclei.template_match` | **Hecho**: 29 pruebas (el proxy con sockets reales; ZAP y Nuclei con APIs falsas, también la cancelación que revoca el permiso). En vivo: sin proxy no hay DNS ni conexión; por el proxy solo pasa el host verificado (otro destino de laboratorio, internet, la BD y los metadatos: 403; sin permiso o revocado: 407). Los escáneres intentaron salir a `interact.sh`, `login.microsoftonline.com` y otros puertos, y el proxy los bloqueó. ZAP: 18 hallazgos en VAmPI, 11 en la endurecida; Nuclei: 11 en VAmPI (OpenAPI expuesto, cabeceras), 1 informativo en la endurecida |
| ~~**9. Hallazgos y re-testeo**~~ ✅ | Huella (con la regla del escáner y la celda, migración 0009), ocurrencias, eventos, estados por cobertura en la misma transacción que la celda y que el cierre, riesgo aceptado y revertir, matriz, proyecto concluido, cierre de hallazgos de operaciones retiradas | **Hecho**: 10 pruebas (nuevo, persistente, resuelto, regresión, no evaluado, cancelada, aceptado que reaparece, escáneres cubiertos por el escaneo entero, operación retirada). En vivo: VAmPI 10 hallazgos `new` → `persistent`; la endurecida 0 hallazgos, 11 celdas en `pass` y el proyecto **concluido** |
| ~~**10. Reportes y protección**~~ ✅ | Reporte JSON, HTML imprimible (CSP por hash, autoescape) y Excel (sin dependencias, sin fórmulas), **paquete de protección** (nginx.conf con solo las mitigaciones de sus hallazgos, compose del gateway y el SIEM, reglas de alerta, LEEME con lo que no cubre) | **Hecho**: 15 pruebas. En vivo: el paquete de VAmPI pasa `nginx -t` y, desplegado delante, la siguiente ejecución del mismo proyecto deja `resolved` los 8 hallazgos de gateway. Encontró y corrigió dos fallos del motor (login que responde 200 al fallar, ráfaga en serie demasiado lenta) |
| ~~**11. Validación con el laboratorio**~~ ✅ | Catálogo de fallas esperadas (`scripts/plataforma/lab-expected.json`, con lo que queda fuera a propósito), contrato propio de la endurecida (`docs/openapi-hardened.yml`), `validate-lab.py` (detección, falsos positivos, estabilidad de resultado **y** cobertura) y job `platform-lab` del CI | **Hecho**: 92,9 % de detección en VAmPI (13/14; falta mass assignment, que VAmPI no deja ver), 0 críticos o altos en la endurecida, dos ejecuciones idénticas en las dos ([`audits/plataforma/validacion.md`](audits/plataforma/validacion.md)). Encontró y corrigió: un login frenado (429) vencía la identidad para siempre, y el mass assignment usaba los `example` del contrato (la 2.ª ejecución chocaba con un duplicado y daba un falso pass) |
| ~~**12. Contrato y traspaso al frontend**~~ ✅ | Contrato OpenAPI 3.1 **generado del código** (entradas desde los modelos Pydantic) y servido en `/openapi.yaml`, guía para el frontend ([`frontend.md`](docs/plataforma/frontend.md)), revisión de los pendientes de hindama (estadísticas y bitácora del admin, exportar a Excel, términos públicos, «miembro desde», recursos sin borrar), panel del admin con la bitácora leída por una función que repite la comprobación en la BD (migración 0010) | **Hecho**: las 59 operaciones del contrato = las de Flask, y un flujo valida la respuesta real de cada una; Schemathesis: 2 733 casos, 0 fallos (encontró los errores del gateway con el tipo equivocado en rutas `.json`, corregido); un cliente construido solo del contrato completa el flujo entero contra el laboratorio. La validación encontró dos respuestas que no cumplían su contrato (`acceptFinding`/`revertFinding`), corregidas |
| **13. Frontend** | Fuera de este plan, en su propio repo ([`kikisaito/-kotaro-frontend`](https://github.com/kikisaito/-kotaro-frontend), con su `PLAN.md` y un documento por fase). Añadió aquí el servicio `platform-web` (perfil `web`), las redes `platformweb` y `platformapi`, el `server` `:9444` del gateway, la entrada `web` del SIEM con 4 alertas y el access token de 2 min del laboratorio | **Hecho** (v1.0.0): 59/59 operaciones usadas desde la interfaz. Encontró en el backend el límite de subida aplicado al listado de contratos (corregido) y que `repeat_of` no se guarda (pendiente) |

**Estrés y escenarios inesperados** (después de la fase 12), en dos rondas (lo de hoy y luego cada módulo): once fallos encontrados y corregidos, entre ellos uno que tumbaba la API entera con 12 conexiones SSE y falsos positivos críticos ante APIs que responden 200 a todo. Detalle en [`docs/plataforma/estres.md`](docs/plataforma/estres.md).

La seguridad de la plataforma (el SIEM, las reglas de alerta nuevas como "bloqueo por destino no permitido" o "abuso de la plataforma", la retención, los respaldos de la BD nueva y los playbooks) se agrega en cada fase, no al final.

## 8. Riesgos del proyecto

| Riesgo | Mitigación |
|---|---|
| Que la plataforma se use para atacar APIs ajenas | Verificación de propiedad, re-verificación antes de cada ejecución, guardia SSRF, proxy de salida, términos de uso, límites por ejecución y bitácora de bloqueos |
| Que una prueba dañe la API del usuario | Solo lectura por defecto, módulos de riesgo con confirmación, limpieza de recursos creados, límites estrictos |
| Fuga de las credenciales de prueba de los usuarios | Cifrado AES-256-GCM con AAD, enmascarado en toda salida, rol del worker con acceso mínimo |
| Falsos positivos que restan confianza | Validación contra el laboratorio en el CI (fase 11) y la política confirmada como referencia, no solo el código de estado |
| Alcance demasiado grande | Las fases 0–11 son el backend completo; si hay que recortar, se aplazan los escáneres (fase 8), el Excel y el panel de administración |

## 9. Decisiones pendientes (con su valor por defecto)

No bloquean el inicio; se confirman en la fase indicada.

| Decisión | Por defecto | Cuándo |
|---|---|---|
| Stack del frontend y cómo guarda la sesión | SPA (React) con access token en memoria y refresh en cookie `HttpOnly` desde la API | Antes de la fase 12 |
| Registro de usuarios | Abierto, con usuario y contraseña (sin verificación de correo) | Fase 2 |
| Nombre del archivo de verificación | `/.well-known/kotaro-verification.txt` | Fase 3 |
| Formato del paquete de protección | `.zip` con `nginx.conf`, `docker-compose.yml`, reglas del SIEM y un `LEEME.md` | Fase 10 |
