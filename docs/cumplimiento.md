# Evaluación de cumplimiento: OWASP, ISO/IEC 27002:2022 y checklist de seguridad

Estado del proyecto kotaro frente a tres marcos. Cada fila indica qué hay, con qué se demuestra y qué falta.

- ✅ **Implementado** y verificado (prueba, auditoría o CI).
- 🟡 **Parcial**: existe, pero no cubre todo lo que pide el control.
- ❌ **Pendiente**.
- ➖ **No aplica** a un proyecto de software de un solo desarrollador (es un control organizacional o de infraestructura). Se documenta la recomendación.

La columna **Rescatable** marca lo que se puede tomar del trabajo de [hindama-backend](https://github.com/The-Tito/hindama-backend) / [hindama-docs](https://github.com/The-Tito/hindama-docs) (detalle en la sección 4).

## 1. Checklist de seguridad

| Área | Requisito | Estado | Evidencia / qué falta | Rescatable |
|---|---|---|---|---|
| Riesgos y gobernanza | Análisis de vulnerabilidades y evaluación de riesgos | ✅ | Fase 4 (Newman, ZAP, Nuclei, Semgrep, k6), [`hallazgos.md`](hallazgos.md), repetido en cada push por el CI; modelo de amenazas STRIDE con riesgos residuales ([`amenazas.md`](amenazas.md)) y decisiones trazables ([`adr/`](adr/README.md)) | Basado en `amenazas.md` y `decisiones/` de hindama |
| | Políticas claras (acceso, respaldo, parcheo) | ✅ | [`politicas.md`](politicas.md) (acceso, parches con plazos por severidad, secretos y llaves) y [`respaldos.md`](respaldos.md); cada regla dice cómo se comprueba | — |
| | Segregación de funciones | 🟡 | Roles definidos en [`politicas.md`](politicas.md); en el sistema: roles de BD separados (dueño, app, respaldo, auditoría), usuario vs. admin. En el proceso: un solo desarrollador, sin revisión obligatoria de PR | Rama protegida + revisión de PR |
| Acceso y datos | Autenticación multifactor (MFA) | ✅ | TOTP (RFC 6238) opcional para usuarios y **obligatorio para administradores**, exigido por la API (sesión con `amr` = `otp`) y por la BD (trigger); ver sección 7 | Basado en la ADR-018 de hindama |
| | Identidades con mínimo privilegio | ✅ | Permisos de BD columna por columna, RLS, rol leído de la BD en cada petición, contenedores sin root ni capacidades | — |
| | Cifrado en tránsito | 🟡 | TLS 1.2/1.3 cliente → Nginx. Dentro de la red Docker (Nginx → API → BD) va en claro, aislado en una red interna | `rds.force_ssl` / TLS a la BD |
| | Cifrado en reposo | ✅ | Secretos de los libros y secretos TOTP con AES-256-GCM (AAD = propósito + fila + versión), llave fuera de la BD y de sus respaldos; contraseñas con argon2id; respaldos cifrados con age. El volumen de PostgreSQL en sí no está cifrado (cifrado de disco: control del host) | Basado en la ADR-007 de hindama |
| | Copias de seguridad 3-2-1 verificadas | ✅ | `pg_dump` cifrado con `age`, 3 copias en 2 medios con 1 fuera del sitio, retención de 7, restauración verificada en cada push; ver [`respaldos.md`](respaldos.md) | Basado en la ADR-003 de hindama |
| Monitoreo e incidentes | EDR / XDR | ➖ | Control del host, fuera del alcance de la API | — |
| | SIEM | ✅ | Vector → Loki → Alertmanager (+ Grafana opcional): bitácora y logs de Nginx centralizados, 11 reglas de alerta cada 15 s, **detección en 7–14 s** y vigilancia de la integridad de la bitácora; probado con ataques reales en cada push ([ADR-013](adr/013-siem-loki-vector-alertmanager.md), sección 12) | — |
| | Plan de respuesta a incidentes documentado y ensayado | ✅ | [`respuesta-incidentes.md`](respuesta-incidentes.md): fases, severidades, 6 playbooks y herramientas (`scripts/ir/`). **Ensayado** con 2 simulacros reales (MTTD 7–8 s, MTTR 3–12 s) que dejaron 4 mejoras aplicadas | — |
| | Auditorías continuas | ✅ | CI en cada push: Semgrep, 265 pruebas, Newman, k6, ZAP; `audits/check.py` falla si algo empeora | — |
| Capacitación y mejora | Concientización (phishing, buenas prácticas) | ➖ | Organizacional | — |
| | Seguridad en el ciclo de vida (DevSecOps) | ✅ | En cada push: SAST (Semgrep), SCA (`pip-audit`), secretos en todo el historial (gitleaks), imagen y Dockerfile (Trivy), DAST (ZAP) y pruebas de seguridad; actions fijadas por SHA y herramientas por versión. Antes de cada commit: `pre-commit` con gitleaks y `detect-private-key` | Tomado del CI de hindama |
| | Simulacros periódicos | ✅ | Política: cada 3 meses, rotando playbooks; los 2 primeros hechos y reproducibles (`scripts/ir/simulacros/`) | — |

## 2. OWASP

| Marco | Cobertura |
|---|---|
| **API Security Top 10 (2023)** | API1, API2, API3, API4, API5, API8 y API9 cubiertos y verificados ([`hallazgos.md`](hallazgos.md), [`metricas.md`](metricas.md)). API6, API7 y API10 fuera de alcance (no hay flujos de negocio sensibles ni peticiones salientes). |
| **ASVS 4.0 (nivel 2, capítulos aplicables)** | V2 autenticación ✅ salvo MFA (V2.8 ❌); V3 sesiones ✅ (JWT corto, rotación, revocación); V4 control de acceso ✅; V5 validación ✅ (incluye NUL, Unicode, JSON malformado: [`pruebas-estres.md`](pruebas-estres.md)); V6 criptografía ✅ (datos sensibles cifrados en reposo); V7 errores y logs ✅; V9 comunicaciones 🟡 (TLS solo hasta Nginx); V13 API ✅; V14 configuración ✅. |
| **Testing Guide** | Pruebas de autenticación, autorización, validación de entrada, manejo de errores, lógica de negocio (carreras) y DoS: [`pruebas-estres.md`](pruebas-estres.md). |

## 3. ISO/IEC 27002:2022

### Controles organizacionales (5) y de personas (6)

| Control | Estado | Evidencia / acción |
|---|---|---|
| 5.1 Políticas de seguridad | ✅ | [`politicas.md`](politicas.md) y [`respaldos.md`](respaldos.md), con revisión semestral |
| 5.2 / 5.3 Roles y segregación de funciones | 🟡 | Roles y responsables por política definidos; segregación técnica aplicada. Falta la revisión de código por otra persona |
| 5.7 Inteligencia de amenazas | ✅ | Modelo STRIDE propio por fronteras de confianza: cada amenaza con su control, su prueba y su estado; 6 riesgos residuales con seguimiento ([`amenazas.md`](amenazas.md)) |
| 5.9 Inventario de activos | ✅ | [`inventario.md`](inventario.md), imágenes fijadas por digest, dependencias fijadas |
| 5.15 – 5.18 Control de acceso e información de autenticación | ✅ | Mínimo privilegio, argon2id, rotación de tokens, rol desde la BD |
| 5.24 – 5.28 Gestión de incidentes | ✅ | Plan con fases, severidades y playbooks; detección con reglas de alerta; contención en segundos; evidencias con cadena de custodia; aprendizaje demostrado (los simulacros dejaron 4 mejoras aplicadas) |
| 5.29 / 5.30 Continuidad y preparación TIC | 🟡 | RPO 24 h, RTO medido en cada restauración verificada, procedimiento de restauración documentado ([`respaldos.md`](respaldos.md)); falta un plan de continuidad completo y un simulacro |
| 5.34 Privacidad y datos personales | ✅ | Política de retención por tipo de dato; la bitácora (IPs) se purga a los 180 días con una función controlada y auditada ([ADR-011](adr/011-retencion-de-la-bitacora.md)) |
| 5.35 Revisión independiente | 🟡 | Auditoría con herramientas de terceros; falta revisión por otra persona |
| 6.3 Concientización y capacitación | ➖ | Organizacional |

### Controles tecnológicos (8)

| Control | Estado | Evidencia / acción |
|---|---|---|
| 8.2 Derechos de acceso privilegiado | ✅ | `@require_admin` exige rol de la BD, MFA activo y sesión iniciada con el segundo factor; la BD impide un admin sin MFA; último admin protegido |
| 8.3 Restricción de acceso a la información | ✅ | RLS + filtro por dueño; 404 uniforme |
| 8.5 Autenticación segura | ✅ | MFA (TOTP) con anti-repetición atómica y bloqueo ante códigos incorrectos, bloqueo progresivo, mensajes uniformes, JWT corto |
| 8.6 Gestión de capacidad | ✅ | Pruebas de estrés por módulo con límites medidos ([`pruebas-estres.md`](pruebas-estres.md)) |
| 8.7 Protección contra malware | ➖ | Del host |
| 8.8 Gestión de vulnerabilidades técnicas | ✅ | `pip-audit` y Trivy (las imágenes de API, BD y respaldo, y la configuración) en el CI; parches del sistema base en cada build; `gosu` eliminado de las imágenes de PostgreSQL. Primera corrida: corregidos `pytest` (CVE-2025-71176) y `libzstd1` (CVE-2026-124851) |
| 8.9 Gestión de la configuración | ✅ | Todo en código (compose, nginx.conf, 01_init.sql), imágenes por digest, `.env` generado |
| 8.12 Prevención de fuga de datos | ✅ | Esquemas de salida con lista blanca, errores sin trazas, logs sin secretos (probado) |
| 8.13 Respaldo de la información | ✅ | Respaldo cifrado 3-2-1, rol de solo lectura, retención, checksum y restauración verificada en CI ([`respaldos.md`](respaldos.md)) |
| 8.14 Redundancia | 🟡 | Recuperación automática medida (BD y API); una sola réplica: un reinicio corta el servicio unos segundos |
| 8.15 Registro (logging) | ✅ | Logs JSON, bitácora de solo inserción con retención de 180 días, `request_id` de extremo a extremo |
| 8.16 Monitoreo | ✅ | Sondas de vida (`/health`, `/health/ready`) y SIEM con 11 reglas de alerta, incluida la integridad de la bitácora y la salud del propio SIEM |
| 8.20 – 8.22 Seguridad y segregación de redes | ✅ | Red interna sin salida, solo Nginx publica un puerto en 127.0.0.1 |
| 8.24 Uso de criptografía | ✅ | TLS 1.2/1.3, argon2id, HS256, AES-256-GCM para los secretos de los libros y los TOTP (AAD con el id de la fila, versión de llave para rotar) y age (X25519) para los respaldos |
| 8.25 – 8.28 Desarrollo seguro y codificación segura | ✅ | Plan por fases, modelo de amenazas y 12 ADRs, revisión con herramientas, ORM parametrizado, validación estricta, `pre-commit` con detección de secretos |
| 8.29 Pruebas de seguridad | ✅ | 173 pruebas (funcionales, seguridad, concurrencia, entradas maliciosas, fallos) + Newman + ZAP en CI |
| 8.31 Separación de entornos | ✅ | BD de pruebas efímera separada; CI con secretos generados |
| 8.32 Gestión de cambios | 🟡 | Git + CI; falta rama protegida con revisión obligatoria |
| 8.33 Información de prueba | ✅ | Datos sintéticos; `newman.json` con credenciales de prueba fuera de git |

## 4. Qué rescatar de hindama

hindama es un proyecto más amplio (un escáner de APIs con frontend, Cognito y despliegue en AWS). Mucho no aplica aquí (Cognito, BFF con cookie, guardia SSRF, colas con Redis), pero estas piezas sí encajan, en orden de valor para kotaro:

| # | Qué | Dónde está en hindama | Para qué en kotaro | Esfuerzo |
|---|---|---|---|---|
| 1 | **CI de DevSecOps**: `pip-audit` (dependencias), Trivy (imagen y Dockerfile/compose), gitleaks y pre-commit | `.github/workflows/ci.yml`, `.pre-commit-config.yaml` | Cierra 8.8 y el DevSecOps del checklist. Se suman como jobs al workflow actual | Bajo |
| 2 | **TOTP obligatorio para administradores**, exigido por la API (no por el frontend) | ADR-018, `tests/integration/test_admin_mfa.py` | MFA del checklist, 8.2 y 8.5. Aquí sin Cognito: `pyotp`, secreto cifrado en la BD, `@require_admin` exige el segundo factor | Medio |
| 3 | **Cifrado AES-256-GCM** con el id de la fila como AAD, versión de llave y rotación | ADR-007, `core/credentials.py` | Cifrado en reposo para `books.secret` (8.24). Lección suya aplicable: la versión de la llave también va en la AAD | Medio |
| 4 | **Respaldo cifrado** con `pg_dump` + `age`, copia fuera del host, retención y **restauración probada** | ADR-003, `deploy/PROCEDIMIENTO.md` | 3-2-1 del checklist, 8.13 y 5.30. Un servicio `backup` en compose y un script de restauración verificada en CI | Medio |
| 5 | **Schemathesis** contra la API en ejecución, con semilla fija | `tests/schemathesis/run.sh` | Fuzzing guiado por el contrato (escenarios no esperados). Requiere un OpenAPI propio de la versión endurecida | Medio |
| 6 | **Retención y purga de la bitácora** (6 meses) y borrado del `DELETE` solo para filas viejas | ADR-015 | 5.34 privacidad: la bitácora guarda IPs | Bajo |
| 7 | **Modelo de amenazas STRIDE** y **ADRs** | `01-arquitectura/amenazas.md`, `decisiones/` | 5.7 y gobernanza: decisiones trazables en lugar de solo `PLAN.md` | Bajo (documental) |
| 8 | `HINDAMA_FAIL_ON_SKIP`: una prueba saltada rompe el CI | `ci.yml` | Evita que una variable faltante oculte las pruebas de RLS | Muy bajo |

**Una observación sobre su consulta propia de CodeQL** (`SqlTextDinamico.ql`): detecta un f-string pasado **directamente** a `sqlalchemy.text()`, pero no el patrón exacto del SQLi de VAmPI, donde el f-string se guarda primero en una variable (`user_query = f"..."` y luego `text(user_query)`). Es la misma limitación que tuvieron Semgrep y ZAP aquí. Para cubrirlo haría falta una consulta de flujo de datos (taint tracking) en lugar de una sintáctica.

**Coincidencia que confirma un hallazgo propio**: hindama encontró que no se podía borrar una cuenta con historial porque las llaves foráneas de la bitácora se revisaban antes de la cascada. En kotaro pasó lo mismo con el trigger de solo inserción y `ON DELETE SET NULL` (corregido en `01_init.sql` y cubierto por una prueba).

## 5. Hoja de ruta propuesta

| Prioridad | Acción | Controles |
|---|---|---|
| ~~1~~ | ~~Jobs de `pip-audit`, Trivy y gitleaks en el CI~~ **Hecho** (ver sección 6) | 8.8, 8.25, DevSecOps |
| ~~2~~ | ~~TOTP obligatorio para administradores~~ **Hecho** (ver sección 7) | 8.2, 8.5, MFA |
| ~~3~~ | ~~Respaldo cifrado + restauración verificada~~ **Hecho** ([`respaldos.md`](respaldos.md)) | 8.13, 5.30, 3-2-1 |
| ~~4~~ | ~~Cifrado AES-GCM de `books.secret`~~ **Hecho** (ver sección 9) | 8.24, cifrado en reposo |
| ~~5~~ | ~~Políticas y plan de respuesta a incidentes con simulacro~~ **Hecho** (ver sección 10) | 5.1, 5.24–5.28 |
| ~~6~~ | ~~Retención de la bitácora, STRIDE y ADRs~~ **Hecho** (ver sección 11) | 5.34, 5.7 |
| ~~7~~ | ~~Colector de logs con alertas~~ **Hecho** (ver sección 12) | 8.16, SIEM |

## 6. Implementado: DevSecOps (prioridad 1)

| Control | Herramienta | Dónde | Primera corrida |
|---|---|---|---|
| Dependencias vulnerables (SCA) | `pip-audit` 2.10.1 | Job `deps` del CI | Producción limpia. Desarrollo: **`pytest` 8.4.2 con CVE-2025-71176** (directorios temporales predecibles), actualizado a 9.2.0; las 176 pruebas siguen pasando |
| Vulnerabilidades de la imagen | Trivy 0.76.2 (HIGH/CRITICAL con corrección) | Job `image` del CI | **`libzstd1` con CVE-2026-124851 (HIGH)** en la base Debian. Corregido aplicando los parches de seguridad del sistema en cada build (`apt-get upgrade` en el Dockerfile): 0 hallazgos |
| Configuración insegura | Trivy `config` | Job `image` del CI | `hardened/Dockerfile` limpio en todas las severidades |
| Secretos en el historial | gitleaks v8.30.1 sobre los 12 commits | Job `secrets` del CI (`fetch-depth: 0`) | 13 coincidencias, **ninguna real**: marcadores de `.env.example`, contraseñas de la BD efímera de pytest, contraseñas sintéticas de las pruebas y el JWT público de ejemplo de VAmPI. Exceptuadas en [`.gitleaks.toml`](../.gitleaks.toml) con patrones exactos; un control confirmó que un token real de AWS o GitHub se sigue detectando incluso en la carpeta de pruebas |
| Secretos antes del commit | `pre-commit` con gitleaks, `detect-private-key` y revisiones básicas | [`.pre-commit-config.yaml`](../.pre-commit-config.yaml) | Probado en un contenedor: pasa sobre el repo y **bloquea** un commit con una clave privada y un token de GitHub |

Lección de esta ronda: el primer escaneo de gitleaks pareció dar "0 secretos" por cómo se leía el reporte (escrito a `/dev/stdout`). Al verificarlo con la salida detallada aparecieron las 13 coincidencias. Un "todo limpio" de una herramienta nueva se confirma con un caso que **deba** fallar.

## 7. Implementado: MFA con TOTP (prioridad 2)

Basado en la ADR-018 de hindama, adaptado a una API sin Cognito y con una mejora: hindama solo puede saber si el administrador **tiene** el TOTP activo (los tokens de Cognito no traen `amr`); aquí la API sabe si **esta sesión** se inició con el segundo factor.

| Pieza | Cómo |
|---|---|
| Algoritmo | TOTP RFC 6238 (HMAC-SHA1, 6 dígitos, 30 s, ±1 paso), con la biblioteca estándar; validado con los vectores del RFC ([`totp.py`](../hardened/app/security/totp.py)) |
| Alta | `POST /mfa/setup` (secreto + URI `otpauth://` para el QR, guardado como pendiente) → `POST /mfa/activate {"code"}`. Al activarlo se cierran todas las sesiones previas (no usaron el segundo factor) |
| Login | Con MFA activo, el login exige `"totp"`; sin él responde 401 `mfa_required`. El token lleva `amr: ["pwd","otp"]` (RFC 8176) y el refresh lo conserva |
| Administradores | `@require_admin` y la lectura de datos ajenos exigen rol admin **y** MFA activo **y** sesión con `otp`. Un token de admin sin `otp` (p. ej. robado de un login solo con contraseña) recibe 403 |
| Base de datos | Migración `0002`: trigger que impide crear, promover o quitarle el MFA a un admin (ni `kotaro_owner` puede), `CHECK` de coherencia secreto ⇔ activo, permisos de `kotaro_app` solo sobre las columnas de MFA |
| Fuerza bruta | Un código incorrecto cuenta como login fallido: el 6º intento recibe 429 (no se pueden probar los 10⁶ códigos) |
| Repetición | Se guarda el último paso de tiempo aceptado con un `UPDATE` condicional atómico: un código no sirve dos veces, ni siquiera en peticiones simultáneas (probado con 6 en paralelo: 1 éxito) |
| Secreto en reposo | AES-256-GCM ([`crypto.py`](../hardened/app/security/crypto.py), ADR-007 de hindama): nonce aleatorio, AAD = propósito + id de la fila + versión de la llave, llave fuera de la BD (`DATA_ENCRYPTION_KEY`). Un secreto copiado a otra fila o a otro campo no se descifra |
| Baja | `POST /mfa/disable {"code","current_password"}`; un admin no puede desactivarlo |
| Pruebas | 55 en [`test_mfa.py`](../hardened/tests/test_mfa.py): vectores del RFC, cifrado y alteraciones, alta, login, repetición (secuencial y en paralelo), bloqueo, baja, administradores y reglas de la BD |

Dependencia nueva: `cryptography`. El job de `pip-audit` encontró vulnerabilidades en tres versiones seguidas (46.0.7, 48.0.1 y 49.0.0) antes de llegar a la 50.0.2, que es la que se usa.

Riesgo aceptado (igual que en hindama): la primera activación ocurre con una sesión que solo usó contraseña. Para un administrador no aplica: la BD exige que ya tenga el MFA activo antes de serlo (el seed lo crea así).

## 8. Implementado: respaldos 3-2-1 (prioridad 3)

Detalle completo en [`respaldos.md`](respaldos.md). Resumen:

| Pieza | Cómo |
|---|---|
| Volcado | `pg_dump` como `kotaro_backup`: solo lectura, `BYPASSRLS` (para incluir los libros), máximo 2 conexiones ([`02_backup_role.sql`](../hardened/db/02_backup_role.sql)) |
| Cifrado | `age` con la llave pública en streaming: el servidor cifra pero no puede descifrar, y el volcado en claro no toca el disco |
| 3-2-1 | BD viva + `./backups/data` en el host + copia S3 externa por `rclone`, verificada con `rclone check` |
| Integridad y retención | SHA-256 por respaldo, manifiesto (esquema, conteos, roles) y retención de 7 en los dos sitios |
| Restauración verificada | 14 comprobaciones en una BD desechable (esquema, datos, RLS, triggers, bitácora inmutable, permisos por columna, admins con MFA); en cada push en el CI |
| Pruebas negativas | Un bit alterado → rechazado por SHA-256; llave equivocada → rechazado por age |

**Hallazgo de esta ronda (control 8.8)**: al escanear la imagen de respaldo, Trivy encontró **26 vulnerabilidades (1 CRITICAL) en `gosu`** y otras **7 HIGH en Alpine**, ambas heredadas de la imagen oficial `postgres:16-alpine`, **que también usaba la BD del stack y el CI no escaneaba**. Corrección: una imagen propia de la BD ([`hardened/db/Dockerfile`](../hardened/db/Dockerfile)) con los parches de Alpine, que corre como `postgres` desde el arranque (sin root, así el entrypoint no necesita `gosu`) y sin `gosu`. Las tres imágenes propias (API, BD y respaldo) quedan con 0 vulnerabilidades HIGH/CRITICAL y el CI las escanea todas.

## 9. Implementado: cifrado en reposo de los secretos de los libros (prioridad 4)

| Pieza | Cómo |
|---|---|
| Columna | `books.secret` (texto) pasa a `books.secret_enc` (BYTEA) en la migración `0003`, con `CHECK` de tamaño |
| Cifrado | El mismo módulo AES-256-GCM del MFA: AAD = `book_secret` + **id del libro** + versión de la llave. La API genera el id antes de insertar, porque forma parte del cifrado |
| Transparencia | La API cifra al escribir y descifra al leer: el contrato de VAmPI (`secret` en el JSON) no cambia; Newman y la demo siguen igual |
| Datos existentes | La migración cifra los secretos ya guardados, y el downgrade los descifra: reversible sin pérdida (probado en `test_zz_migration_book_secrets.py` y sobre la BD local real: 7 libros) |
| Integridad | Un secreto cifrado copiado a otro libro, aunque sea del mismo dueño, no se descifra: la API responde 500 genérico sin filtrar nada, y una migración se niega a pasar por encima de un dato corrupto |
| Respaldos | Un respaldo robado, **aun descifrado con la llave de age**, ya no muestra los secretos: 0 coincidencias, contra 1 en el respaldo hecho justo antes de migrar. La restauración verificada comprueba que no exista una columna en claro y que todos los secretos tengan el formato cifrado |
| Pruebas | 8 nuevas (sin texto en claro en la BD, nonce aleatorio, 2000 caracteres multibyte, secreto copiado a otra fila, sin columna en claro, el rol de respaldo solo ve texto cifrado, límite de tamaño, migración de ida y vuelta con datos) |

Pendiente operativo: los respaldos **anteriores** a la migración siguen teniendo los secretos en claro hasta que la retención (7 copias) los elimine. Para purgarlos ya, se borran a mano de `backups/data/` y del sitio externo.

## 10. Implementado: políticas, plan de respuesta y simulacros (prioridad 5)

| Entregable | Contenido |
|---|---|
| [`politicas.md`](politicas.md) | Roles y segregación; políticas de control de acceso, de vulnerabilidades y parches (plazos: crítica 48 h, alta 7 días, media 30 días) y de secretos y llaves (dónde vive cada uno, copia fuera de línea, cómo se rota). Cada regla dice con qué control o prueba se comprueba |
| [`respuesta-incidentes.md`](respuesta-incidentes.md) | Ciclo NIST SP 800-61 mapeado a ISO 27002 5.24–5.28, clasificación por severidad, fuentes de detección, 6 playbooks (robo de sesión, fuerza bruta, ataque a un admin, fuga de secretos, pérdida de datos, vulnerabilidades) y recolección de evidencias |
| `scripts/ir/` | `report.sh` (detección con 6 reglas de alerta, código 2 si hay alertas), `revoke-user.sh` (corta todas las sesiones al instante, también los access tokens), `block-ip.sh` (bloqueo en Nginx con validación y vuelta atrás) |
| Simulacros | [Robo de sesión](simulacros/2026-11-28-robo-de-sesion.md) (MTTD 7 s, MTTR 3 s) y [fuerza bruta distribuida](simulacros/2026-11-28-fuerza-bruta.md) (MTTD 8 s, MTTR 12 s), reproducibles en `scripts/ir/simulacros/` |

**Lo que aportaron los simulacros** (el valor de "ensayado"):

1. El reporte señalaba la IP de la **víctima** como origen del reuso de token → ahora muestra también las IPs del atacante.
2. Un ataque distribuido frenado por el rate limiting era **invisible**, porque el evento no guardaba la cuenta atacada, y solo se bloquearon 2 de 6 IPs → `target` en el evento, una regla de alerta nueva y 2 pruebas. Verificado repitiendo el simulacro: se detectan y se bloquean todas.
3. "Bloquear todas las IPs que atacaron la cuenta" **bloquea también a la víctima** → salvaguarda en el playbook.
4. La revocación automática de un token reusado **no corta el access token del atacante** (hasta 15 min) → `revoke-user.sh` lo cubre; la contención automática queda como mejora pendiente.

## 11. Implementado: retención de la bitácora, STRIDE y ADRs (prioridad 6)

| Entregable | Contenido |
|---|---|
| Migración 0004 | `kotaro.purge_security_events()`: única vía de borrado de la bitácora, solo para el owner. Rechaza retenciones menores a 180 días, borra solo eventos más viejos y registra cada purga (`events_purged`: cuántos, hasta qué fecha, quién). El trigger comprueba el mínimo **fila por fila**: ni imitando la marca de la función se borra un evento reciente. `UPDATE` y `TRUNCATE` siguen prohibidos. Reversible |
| Pruebas | `test_retention.py` (16) y `test_zz_migration_retention.py` (downgrade y upgrade); la app no puede ejecutar la purga (`test_db_privileges.py`) |
| `scripts/maintenance.sh` | Aplica las retenciones (bitácora y refresh tokens vencidos), pensado para cron |
| [`politicas.md`](politicas.md#4-política-de-retención-de-datos) | Política de retención por tipo de dato |
| [`amenazas.md`](amenazas.md) | STRIDE por fronteras de confianza: 30 amenazas, cada una con control, prueba y estado; 6 riesgos residuales con decisión y seguimiento |
| [`adr/`](adr/README.md) | 12 decisiones de arquitectura (contexto, decisión, consecuencias y alternativas), desde el contrato con VAmPI hasta la retención |

## 12. Implementado: SIEM (prioridad 7)

| Entregable | Contenido |
|---|---|
| Servicios (`docker-compose.yml`, red interna `siem`) | `siem-shipper` (bitácora → colector, como `kotaro_siem` de solo lectura), Vector (colector: bitácora, syslog de Nginx y webhook de Alertmanager), Loki (almacenamiento, retención de 180 días y ruler), Alertmanager (agrupación y enrutamiento por severidad) y Grafana opcional (perfil `siem-ui`, solo `127.0.0.1:3000`) |
| [`siem/rules/kotaro.yaml`](../siem/rules/kotaro.yaml) | 11 reglas cada 15 s: las 6 de `report.sh`, purga de la bitácora, **integridad de la bitácora**, **SIEM sin datos**, escaneo y errores 5xx en el gateway. Cada una indica su playbook |
| Integridad (riesgo R4) | El shipper comprueba cada 15 s que los triggers sigan activos y que los eventos recientes no desaparezcan ni cambien (resumen por fila). Probado: con los triggers desactivados, un evento borrado y otro editado en la BD → 3 alertas críticas y la copia de Loki conserva los originales. Playbook nuevo PB-7 |
| Pruebas | `test_siem_shipper.py` (20: envío, cursor tras reinicio, colector caído, lotes, integridad, mínimo privilegio) y `scripts/siem/test-alerts.sh` en el CI: ataques reales y cada alerta debe llegar a Alertmanager |
| Detección medida | Robo de sesión, fuerza bruta y ataque distribuido: alerta activa **7–14 s** después del ataque (2 corridas medidas). Manipulación de la bitácora: **18–22 s**. Antes dependía de que alguien ejecutara `report.sh` |
| Imágenes de terceros | Trivy en el CI también sobre Loki, Vector, Alertmanager y Grafana. 3 vulnerabilidades HIGH sin imagen corregida publicada, registradas como excepciones con vencimiento (2026-12-05) en [`siem/trivyignore.yaml`](../siem/trivyignore.yaml), acotadas al binario afectado |
| [ADR-013](adr/013-siem-loki-vector-alertmanager.md) | Por qué este diseño, qué cuesta (~190 MB de RAM) y qué queda: un SIEM en otra máquina para que ni root en el host pueda borrar la copia |

**Excepciones vigentes a la política de parches** (sección 2 de [`politicas.md`](politicas.md#2-política-de-gestión-de-vulnerabilidades-y-parches)): CVE-2026-78661 (Alertmanager), CVE-2026-21728 y CVE-2026-28377 (Grafana). Vencen el 2026-12-05; el CI vuelve a fallar ese día si no se actualizaron.

## 13. Implementado: contención automática del reuso de tokens (riesgo R1)

| Entregable | Contenido |
|---|---|
| Migración 0005 | `users.sessions_valid_after` y `rotate_refresh_token` ampliada: ante un reuso, en la misma transacción, revoca todos los refresh tokens del usuario e invalida todos sus access tokens. La API los rechaza con el motivo `sessions_revoked`. Reversible |
| Pruebas | 4 nuevas en `test_security_auth.py`: el access token del atacante muere al instante, se cortan las demás sesiones de la cuenta, la víctima puede volver a entrar y otros usuarios no se ven afectados |
| Simulacro | SIM-2026-001 repetido: el access token del atacante pasa de **200 durante hasta 15 min** a **401 en el mismo instante** de la detección |
| [ADR-014](adr/014-contencion-automatica-del-reuso.md) | Decisión, costo aceptado (la víctima vuelve a iniciar sesión) y alternativas |

Con esto se cierran todas las lecciones de los simulacros y el riesgo residual R1.
