# Reporte: hardening de una API REST

**Proyecto kotaro** · VAmPI (vulnerable a propósito) frente a una versión endurecida propia con los mismos endpoints, llevada después a un nivel de operación segura según OWASP e ISO/IEC 27002:2022.

## 1. Resumen

Se tomó [VAmPI](https://github.com/erev0s/VAmPI), una API deliberadamente vulnerable, como línea base, y se construyó desde cero una versión endurecida en Flask que expone **los mismos endpoints con el mismo contrato**. Así las mismas pruebas corren contra las dos versiones, cambiando solo la URL base.

El trabajo tuvo dos etapas:

1. **Hardening de la API** (Fases 0–6 de [`PLAN.md`](../PLAN.md)): cerrar los riesgos del OWASP API Security Top 10 presentes en VAmPI y medirlo.
2. **Operación segura** (prioridades 1–7 de [`cumplimiento.md`](cumplimiento.md)): pruebas de estrés y escenarios no esperados, y los controles de un checklist de seguridad basado en ISO 27002 (MFA, cifrado en reposo, respaldos 3-2-1, DevSecOps, respuesta a incidentes ensayada, retención de datos, modelo de amenazas y SIEM).

| Resultado | Antes (VAmPI) | Después |
|---|---|---|
| Pruebas de seguridad de Newman (métrica principal) | 1/14 | **14/14** |
| Ataques BOLA bloqueados | 0/3 | **3/3** |
| Intentos de login evaluados antes de frenar la fuerza bruta (k6) | 20 de 20, nunca frena | **5**, también rotando IPs |
| Ataques de la demo resistidos | 0/8 | **8/8** |
| Hallazgos ZAP / Nuclei / Semgrep | 7 / 13 / 7 (3 ERROR) | 3 / 3 / 2, todos informativos, aceptados o falsos positivos |
| Errores 5xx bajo estrés (7 módulos, ~81 000 peticiones) | — | **0** |
| Tiempo hasta detectar un ataque | Nunca (sin registro) | **7–14 s**, automático (SIEM) |
| Tiempo hasta cortar una sesión robada | Nunca (JWT sin revocación) | **Inmediato**, automático |
| Restauración desde respaldo | No hay respaldos | **Verificada en cada push** |
| Pruebas automatizadas | — | **289** (96 % de cobertura) + 6 jobs de CI |

Se identificaron **19 hallazgos** en VAmPI, 5 de ellos críticos (toma de cuenta por BOLA, contraseñas expuestas, mass assignment, inyección SQL y secreto de JWT hardcodeado). Todos están cerrados, y **ninguno de los críticos de lógica lo detectó un escáner automático**. Las pruebas de estrés y los simulacros de incidentes encontraron **9 problemas más** en la propia versión endurecida, todos corregidos.

## 2. Objetivo y alcance

- **Objetivo**: demostrar, con métricas reproducibles, que un conjunto de controles cierra los riesgos del [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) presentes en VAmPI sin romper la funcionalidad, y que el sistema se puede operar de forma segura: detectar, contener y recuperarse de un incidente.
- **Alcance**: los 14 endpoints de VAmPI (inventario en [`inventario.md`](inventario.md)), la base de datos, el gateway, los respaldos, el monitoreo y el pipeline de CI.
- **Marcos**: OWASP API Security Top 10 (2023), OWASP ASVS 4.0 e ISO/IEC 27002:2022 (mapeo completo en [`cumplimiento.md`](cumplimiento.md)).
- **Fuera de alcance**: API6 (flujos de negocio sensibles), API7 (SSRF: la API no hace peticiones salientes) y API10, más allá de lo que cubren los controles generales. También los controles que no dependen de la API: EDR/XDR en el host, capacitación del personal y cifrado del disco.

## 3. Metodología

1. **Línea base intacta**: VAmPI corre sin modificaciones, en modo vulnerable, con la imagen fijada por digest y el código clonado en el mismo commit (`f16052d`).
2. **Inventario verificado**: cada endpoint de la especificación OpenAPI se probó a mano y se documentó con su riesgo ([`inventario.md`](inventario.md)).
3. **Versión endurecida construida desde la BD**: primero el esquema, los roles y los privilegios; después la API; al final el gateway.
4. **Contrato compartido**: la versión endurecida respeta los nombres de campo de VAmPI (`auth_token`, `book_title`, `Books`…), así que una misma colección de pruebas sirve para las dos.
5. **Mismas herramientas, mismas versiones, mismos parámetros**: [`audits/run.sh`](../audits/run.sh) corre Newman, k6, Semgrep, ZAP y Nuclei en contenedores unidos a la red de cada versión, con las imágenes registradas por digest en `audits/<fase>/VERSIONS.md`.
6. **Newman como métrica principal**: los escáneres casi no detectan BOLA ni mass assignment, porque no saben que hay dos usuarios. La colección modela a un atacante y a una víctima, y cada prueba `[SEC]` afirma el resultado seguro: contra VAmPI fallan, y ese número es la métrica del "antes".
7. **Estrés y escenarios no esperados**: cada módulo bajo carga (k6), picos y carga sostenida, entradas inesperadas, carreras de concurrencia y caídas de la BD y la API ([`pruebas-estres.md`](pruebas-estres.md)).
8. **Ataques reales para los controles operativos**: los simulacros de incidentes y la prueba del SIEM atacan el stack desde contenedores con IPs propias, y miden cuánto se tarda en detectar y contener.
9. **Cada decisión, documentada**: 14 ADRs ([`adr/`](adr/README.md)) y un modelo de amenazas STRIDE ([`amenazas.md`](amenazas.md)) donde cada amenaza tiene su control y la prueba que lo demuestra.
10. **Verificación continua**: un CI que en cada push repite todo lo anterior que se puede automatizar.

## 4. Arquitectura

```
            ┌──────────────────────────┐
 Pruebas ──▶│ VAmPI vulnerable :5000   │  (SQLite interno, sin tocar)
 (Newman,   └──────────────────────────┘
  k6, ZAP)  ┌──────────┐   ┌─────────────────────┐   ┌──────────────┐   ┌───────────────┐
         ──▶│ Nginx    │──▶│ API endurecida      │──▶│ PostgreSQL   │──▶│ Respaldos age │
            │ :8443 TLS│   │ Flask + Gunicorn    │   │ (red interna)│   │ local + externo│
            └────┬─────┘   └─────────────────────┘   └──────┬───────┘   └───────────────┘
                 │ syslog                       bitácora    │ siem-shipper (solo lectura)
                 ▼                                          ▼
            ┌───────────────────────────────────────────────────────┐
            │ SIEM: Vector ─▶ Loki (+ 11 reglas) ─▶ Alertmanager    │
            │       Grafana opcional en :3000                       │
            └───────────────────────────────────────────────────────┘
```

Defensa en profundidad: cada control importante existe en al menos dos capas.

| Riesgo | Gateway (Nginx) | API (Flask) | Base de datos (PostgreSQL) |
|---|---|---|---|
| BOLA | — | Filtro por dueño en cada consulta; 403/404 | **Row-Level Security** por `app.user_id` |
| Mass assignment / escalada | — | `extra="forbid"` en Pydantic | `kotaro_app` **sin permiso** sobre la columna `role` |
| Toma de cuenta de un admin | — | Endpoints de admin exigen sesión con MFA (`amr` = `otp`) | Trigger: no puede existir un admin sin MFA |
| Fuerza bruta / abuso | `limit_req` por IP; blocklist | 5/min por IP y por username; 100/min por usuario | Bloqueo progresivo atómico (1, 5, 15 min) |
| Robo de sesión | — | JWT de 15 min; rechazo de tokens anteriores al corte | Refresh de un solo uso; ante un reuso, **corta todas las sesiones** |
| Robo de datos (volcado, respaldo) | TLS 1.2/1.3 | Secretos cifrados con AES-256-GCM, llave fuera de la BD | Respaldos cifrados con age; rol de respaldo de solo lectura |
| Datos inválidos | Body máximo 16 KB | Validación estricta, body 16 KB, paginación ≤ 50 | `CHECK`s y longitudes máximas |
| Inyección | — | Solo ORM y parámetros | Usuario sin DDL, `statement_timeout` |
| Borrar la evidencia | — | La API solo puede insertar en la bitácora | Bitácora de solo inserción, también para el dueño; **copia externa en el SIEM** que detecta la manipulación |

Solo Nginx publica un puerto, y solo en `127.0.0.1:8443` (Grafana, opcional, en `127.0.0.1:3000`). La API, la BD y el SIEM viven en redes internas sin salida a internet. Todos los contenedores corren sin root, sin capacidades y con el sistema de archivos de solo lectura.

## 5. Hallazgos

### 5.1 VAmPI (el "antes")

El detalle de los 19 hallazgos, con su evidencia y el control que los cierra, está en [`hallazgos.md`](hallazgos.md). Los críticos:

| # | Hallazgo | OWASP 2023 |
|---|---|---|
| H1 | Cualquier usuario cambia la contraseña de otro (toma de cuenta) | API1 |
| H2 | `/users/v1/_debug` sin auth devuelve todas las contraseñas en texto plano | API3 / API9 |
| H3 | `"admin": true` en el registro crea un administrador | API3 |
| H4 | Inyección SQL en `GET /users/v1/{username}`, con el SQL y la traza en la respuesta | API8 (inyección) |
| H18 | Secreto de firma de JWT hardcodeado (`'random'`): cualquiera puede forjar tokens | API2 / API8 |

### 5.2 La versión endurecida, bajo estrés y en simulacros

Problemas que no encontró ninguna prueba funcional ni ningún escáner, solo la carga, las entradas inesperadas y los ataques simulados. Todos corregidos y cubiertos por pruebas.

| Origen | Problema | Corrección |
|---|---|---|
| Entradas inesperadas | Un carácter NUL en el body o la ruta daba **500** | Validador global y `DataError` → 400 |
| Caída de la BD | La API respondía 500 y la sonda de salud decía "ok" | 503 con `Retry-After` y `/health/ready` |
| Estrés a través de Nginx | 1 de cada ~5 000 peticiones recibía **502** | Keepalive de Gunicorn mayor que el de Nginx |
| Simulacro de robo de sesión | El reporte señalaba la IP de la **víctima** como atacante | El reporte muestra las IPs de toda la sesión |
| Simulacro de robo de sesión | El access token del atacante seguía sirviendo **15 min** tras la detección | Contención automática en la BD ([ADR-014](adr/014-contencion-automatica-del-reuso.md)) |
| Simulacro de fuerza bruta | Un ataque desde 6 IPs, frenado por el rate limiting, era **invisible** para la respuesta | El evento guarda la cuenta atacada; regla de ataque distribuido |
| Simulacro de fuerza bruta | "Bloquear todas las IPs atacantes" bloqueaba también **a la víctima** | Las IPs con historial legítimo van a revisión manual |
| Escaneo de imágenes (Trivy) | La imagen oficial de PostgreSQL traía **33** vulnerabilidades HIGH/CRITICAL | Imagen propia sin root y sin `gosu` |
| Escaneo de dependencias | `cryptography` y `pytest` vulnerables | Versiones corregidas, fijadas |

## 6. Controles implementados

| Área | Controles | Dónde |
|---|---|---|
| **Base de datos** | Esquema `kotaro`; UUID; `CHECK`s; roles `kotaro_owner` / `kotaro_app` / `kotaro_backup` / `kotaro_siem` / `kotaro_auditor` con privilegios columna por columna; RLS en `books`; triggers de integridad (dueño inmutable, último admin protegido, admin con MFA, revocación al cambiar la contraseña); funciones atómicas para el login y la rotación de tokens; bitácora de solo inserción | `01_init.sql`, migraciones 0001–0005 |
| **Autenticación** | argon2id; JWT HS256 de 15 min con algoritmo, emisor, audiencia y tipo obligatorios; refresh rotatorio con detección de reuso y **contención automática**; mismo 401 y mismo tiempo para usuarios inexistentes; **MFA TOTP**, obligatorio para administradores | Pasos 2.4–2.6, ADR-004, 008, 014 |
| **Autorización** | `@require_auth` / `@require_admin` con el usuario y el rol leídos de la BD en cada petición; propiedad en usuarios (403) y libros (404 uniforme); `_debug` y `/createdb` eliminados | Pasos 2.7–2.9 |
| **Entrada y errores** | Pydantic `extra="forbid"`; 413/415/422/400; paginación acotada; validador de NUL; manejador global con `request_id` y sin trazas | Pasos 2.10–2.11 |
| **Abuso** | Rate limiting (Flask-Limiter + Nginx); bloqueo progresivo; IP real con ProxyFix; blocklist de IPs en Nginx | Paso 2.12, Fase 3 |
| **Configuración** | Cabeceras (CSP, HSTS, nosniff, DENY, COOP/COEP, Permissions-Policy…); CORS con lista blanca; TLS 1.2/1.3; contenedores sin root, sin capacidades y de solo lectura; secretos solo en `.env` | Paso 2.13, Fase 3 |
| **Cifrado en reposo** | Secretos de los libros y TOTP con AES-256-GCM; el AAD une cada dato a su fila; la llave nunca está en la BD ni en sus respaldos | ADR-010 |
| **Respaldos 3-2-1** | `pg_dump` con un rol de solo lectura, cifrado con age, copia local y externa, retención de 7, **restauración verificada en cada push** | [`respaldos.md`](respaldos.md), ADR-009 |
| **DevSecOps** | En cada push: Semgrep, `pip-audit`, gitleaks sobre todo el historial, Trivy (imágenes propias y del SIEM, y Dockerfiles), pytest y el stack completo con Newman, k6, ZAP, la prueba del SIEM y la restauración. Acciones fijadas por SHA; `pre-commit` con detección de secretos | [`.github/workflows/security.yml`](../.github/workflows/security.yml) |
| **Detección (SIEM)** | Bitácora y logs de Nginx centralizados; 11 reglas cada 15 s; vigilancia de la integridad de la bitácora; alertas con su playbook | ADR-013 |
| **Respuesta a incidentes** | Plan NIST SP 800-61 con 7 playbooks; herramientas de detección y contención (`scripts/ir/`); 2 simulacros reales y reproducibles | [`respuesta-incidentes.md`](respuesta-incidentes.md) |
| **Gobierno** | Políticas de acceso, parches (con plazos por severidad), secretos y retención; modelo STRIDE; 14 ADRs | [`politicas.md`](politicas.md), [`amenazas.md`](amenazas.md) |

## 7. Métricas

### 7.1 Antes y después

Generadas a partir de los resultados con [`audits/summarize.py`](../audits/summarize.py); tabla completa en [`metricas.md`](metricas.md).

| Métrica | Peso | Antes | Después |
|---|---|---|---|
| Pruebas de seguridad de Newman que pasan | **Principal** | 1/14 | 14/14 |
| Ataques BOLA bloqueados | **Principal** | 0/3 | 3/3 |
| Intentos de login evaluados antes de frenar (misma IP / rotando IPs) | Alto | 20 / 20 | 5 / 5 |
| Alertas de ZAP (bajas + informativas) | Complementario | 3 + 4 | 0 + 3 |
| Hallazgos de Nuclei | Complementario | 13 | 3 |
| Hallazgos de Semgrep | Complementario | 3 ERROR + 4 WARNING | 2 WARNING (falsos positivos) |
| Cabeceras de seguridad que verifica Newman (nosniff, CSP, no-store) | Complementario | 0/3 | 3/3 |
| Cabecera `Server` sin versión | Complementario | No (`Werkzeug/2.2.3 Python/3.11.15`) | Sí |
| Pruebas funcionales | Regresión | 7/7 | 7/7 |

**Demo** (`python tests/demo.py`): los mismos 8 ataques lado a lado.

| Ataque | VAmPI | Endurecida |
|---|---|---|
| BOLA: leer el secreto de un libro ajeno | 200 + secreto filtrado | 404 |
| BOLA: cambiar la contraseña de otro | 204 | 403 |
| Mass assignment: `"admin": true` | 200 y queda como admin | 422 |
| Endpoint `_debug` sin token | 200 + contraseñas en claro | 404 |
| Inyección SQL en el username | 500 + SQL en la respuesta | 404 |
| Enumeración de usuarios en el login | mensajes distintos | mensajes iguales |
| Fuerza bruta (10 logins fallidos) | ningún 429 | 429 |
| Exceso de peticiones (150 seguidas) | las 150 atendidas | 429 desde la petición 23 (Nginx) |

### 7.2 Resiliencia y operación

| Métrica | Resultado | Cómo se mide |
|---|---|---|
| Errores 5xx bajo carga (7 módulos, picos y 3 min sostenidos) | **0** | k6, [`pruebas-estres.md`](pruebas-estres.md) |
| Capacidad con un solo worker | ~135 lecturas/s; login ~24/s (argon2id, deliberadamente costoso) | k6 |
| Carreras de concurrencia (mismo refresh token, mismo registro, login paralelo) | Nunca dos sesiones, nunca duplicados, contador de fallos exacto | `test_unexpected.py` |
| Detección de robo de sesión, fuerza bruta y ataque distribuido | **7–14 s**, automática | `scripts/siem/test-alerts.sh` (también en el CI) |
| Detección de manipulación de la bitácora | **18–22 s**, y la copia del SIEM conserva los eventos originales | Ídem |
| Contención de una sesión robada | **Inmediata** (antes de ADR-014: hasta 15 min) | Simulacro SIM-2026-001 repetido |
| Contención manual en los simulacros (MTTR) | 3–12 s | [`simulacros/`](simulacros/2026-11-28-robo-de-sesion.md) |
| Restauración desde respaldo | Verificada en cada push (esquema, conteos, roles, triggers, cifrado) | `restore-test.sh` |
| RPO / retención | 24 h; 7 copias en 2 sitios | [`respaldos.md`](respaldos.md) |

### 7.3 Cumplimiento

| Marco | Cumplido | En parte | Fuera de alcance |
|---|---|---|---|
| Checklist de seguridad (15 requisitos) | **11** | 2 | 2 |
| ISO/IEC 27002:2022 (29 controles evaluados) | **22** | 5 | 2 |
| OWASP API Top 10 2023 (riesgos presentes en VAmPI) | **Todos cerrados** | — | API6, API7, API10 |

Lo que queda "en parte" es casi todo **organizacional**: la revisión de código por otra persona (segregación de funciones, revisión independiente, gestión de cambios), TLS dentro de la red interna y la redundancia de una sola réplica. El detalle, con la evidencia de cada control, está en [`cumplimiento.md`](cumplimiento.md).

## 8. Verificación continua

- **pytest**: 289 pruebas contra una PostgreSQL efímera inicializada con el mismo `01_init.sql` y todas las migraciones: funcionales; de autenticación, autorización, límites y cabeceras; de privilegios de cada rol de la BD; MFA; cifrado; retención; el shipper del SIEM; escenarios inesperados y carreras; y migraciones de ida y vuelta. Cobertura del 96 %, con umbral del 80 % y `filterwarnings = error`.
- **CI** ([`.github/workflows/security.yml`](../.github/workflows/security.yml)), 6 jobs en cada push: Semgrep; `pip-audit`; gitleaks sobre todo el historial; Trivy (imágenes propias, imágenes del SIEM y Dockerfiles); pytest; y el stack completo con Newman, k6, Semgrep, ZAP, la prueba de alertas del SIEM y un respaldo cifrado con restauración verificada. [`audits/check.py`](../audits/check.py) lo hace fallar si alguna prueba de seguridad no pasa.
- **Excepciones con vencimiento**: 3 vulnerabilidades HIGH en imágenes de terceros del SIEM, sin corrección publicada, están registradas en `siem/trivyignore.yaml` hasta el **2026-12-05**. Ese día el CI vuelve a fallar a propósito, para obligar a revisarlas.

## 9. Lecciones aprendidas

- **Los escáneres no ven la lógica.** ZAP, Nuclei y Semgrep no detectaron BOLA, mass assignment, la fuerza bruta, la enumeración ni el SQLi de VAmPI (este último, porque la consulta pasa por una variable intermedia). Sin una colección que modele atacante y víctima, la versión vulnerable habría parecido casi limpia.
- **Ensayar encuentra lo que el diseño no ve.** Los dos simulacros dejaron 5 mejoras. La más importante: la detección de reuso de tokens funcionaba, pero el atacante seguía dentro 15 minutos. Ninguna prueba lo había marcado como fallo, porque cada pieza hacía lo que se le pidió.
- **Los controles pueden cegar a la respuesta.** El rate limiting frenaba bien un ataque distribuido, pero el evento no decía qué cuenta se atacaba, así que el ataque era invisible para quien respondía. Un control eficaz también tiene que dejar evidencia útil.
- **Contener sin dañar a la víctima.** Bloquear "todas las IPs que atacaron la cuenta" bloqueaba también a su dueño, y el reporte de reuso señalaba a la víctima como atacante. Cada herramienta de respuesta necesita salvaguardas propias.
- **La evidencia necesita salir del sistema que la produce.** Una bitácora inmutable protege contra la API, pero no contra el dueño del esquema. Solo una copia externa que verifique la integridad cierra ese hueco, y la prueba lo demostró: el evento borrado seguía en el SIEM.
- **Los privilegios mínimos se notan en el código.** Que `kotaro_app` tenga permisos columna por columna obligó a escribir los `INSERT` y `UPDATE` de forma explícita: el ORM incluía columnas no asignadas y la BD lo rechazaba. Es justo el comportamiento buscado.
- **Probar contra una BD real.** Los casts `::VARCHAR` del driver, el trigger de solo inserción que rompía una clave foránea y los permisos del rol de respaldo solo aparecieron contra PostgreSQL real. Con mocks habrían pasado inadvertidos.
- **Una imagen oficial no es una imagen segura.** La de PostgreSQL traía 33 vulnerabilidades HIGH/CRITICAL, casi todas en un binario (`gosu`) que ni siquiera hace falta si el contenedor no arranca como root.

## 10. Riesgos residuales y limitaciones

Riesgos residuales del modelo de amenazas, con su decisión ([`amenazas.md`](amenazas.md#3-riesgos-residuales)):

| # | Riesgo | Decisión |
|---|---|---|
| R1 | ~~El access token del atacante sobrevive a la detección de un reuso~~ | **Cerrado** (ADR-014) |
| R2 | Un ataque distribuido satura el login (argon2id) | Aceptado para un servidor; mitigación futura: límite global y más capacidad |
| R3 | El bloqueo de cuenta deja fuera también al dueño | Aceptado (bloqueos cortos y crecientes) |
| R4 | El dueño del esquema podría borrar la bitácora | **Mitigado** con el SIEM; queda root en el host |
| R5 | Sin firma ni SBOM de las imágenes | Aceptado para el alcance |
| R6 | Rate limiting en memoria, un solo worker | Aceptado (ADR-012) |

Limitaciones de la medición:

- ZAP y Nuclei corrieron **sin autenticación** en las dos fases (mismos parámetros). El JWT de VAmPI dura 60 s, menos que un escaneo activo.
- La colección de Newman y la demo corren desde una sola IP: en la endurecida, sus logins legítimos agotan la cuota y la prueba de fuerza bruta ve 429 desde el primer intento. El conteo exacto lo da k6.
- Todo corre en un solo equipo: el "sitio externo" de los respaldos y el SIEM son contenedores del mismo host. En producción irían a otra máquina o a la nube, cambiando solo su destino.
- El certificado es autofirmado y HSTS tiene `max-age=300` en local, de forma deliberada.
- Las severidades son cualitativas, no CVSS.

## 11. Trabajo futuro

- Revisión de código por otra persona y rama protegida: cierra los 3 controles organizacionales que quedan en parte.
- Escaneo autenticado con ZAP (replacer de `Authorization` con un token renovado durante el escaneo).
- Redis para el rate limiting y más de un worker o réplica (R2, R6, redundancia).
- CAPTCHA o MFA tras varios fallos, para cerrar el bloqueo de cuenta ajeno (R3).
- Firma de imágenes y SBOM en el CI (R5).
- SIEM y respaldos en otra máquina (lo residual de R4).
- Rotación de `JWT_SECRET` con `kid` y varias claves activas; secretos en un gestor (Vault, SOPS).
- TLS también dentro de la red interna (Nginx → API → BD).
- Certificados reales (ACME) y HSTS de producción.

## 12. Cómo reproducir

```bash
# Versión vulnerable
docker compose -f vulnerable/docker-compose.yml up -d

# Versión endurecida (incluye el SIEM)
python scripts/gen-env.py && bash nginx/gen-dev-cert.sh
docker compose up -d --build --wait && docker compose run --rm seed

# Pruebas, demo y auditoría
docker compose --profile test run --rm --build tests
python tests/demo.py
bash audits/run.sh before && bash audits/run.sh after
python audits/summarize.py --write

# Estrés, respaldo y operación
bash audits/stress.sh capacidad && bash audits/stress.sh proteccion && bash audits/resilience.sh
bash scripts/gen-backup-key.sh && docker compose --profile backup run --rm backup && bash scripts/restore-test.sh
bash scripts/siem/test-alerts.sh                      # ataques reales y alertas del SIEM
bash scripts/ir/simulacros/robo-de-sesion.sh          # simulacro de incidente
```
