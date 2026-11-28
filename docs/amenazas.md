# Modelo de amenazas (STRIDE)

ISO/IEC 27002:2022 **5.7** (inteligencia de amenazas) y **8.25–8.27** (desarrollo y arquitectura seguros). Sirve para comprobar que cada amenaza tiene un control, y que cada control tiene una prueba que lo demuestra. Las decisiones de diseño detrás de los controles están en [`adr/`](adr/README.md).

Revisión: con cada cambio de arquitectura y, como mínimo, en la revisión semestral de las [políticas](politicas.md#5-revisión-de-las-políticas).

## 1. Sistema y fronteras de confianza

```mermaid
flowchart LR
    C[Cliente<br/>no confiable] -- "HTTPS (TLS 1.2/1.3)" --> N
    subgraph host [Servidor]
      N[Nginx<br/>TLS, límites, blocklist] -- "HTTP, red interna" --> A[API Flask<br/>kotaro_app]
      A -- "SQL, red interna" --> D[(PostgreSQL<br/>RLS, triggers)]
      B[backup<br/>kotaro_backup] -- "pg_dump" --> D
      O[Operador<br/>kotaro_owner, scripts/ir] --> D
    end
    B -- "age + rclone" --> X[(Sitio externo)]
    subgraph siem [Red interna siem]
      V[Vector] --> L[(Loki + reglas)] --> M[Alertmanager]
    end
    N -- syslog --> V
    S[siem-shipper<br/>kotaro_siem] -- "SELECT" --> D
    S --> V
    G[GitHub / CI] -. "imágenes y código" .-> host
```

| # | Frontera | Qué cruza | Supuesto |
|---|---|---|---|
| F1 | Internet → Nginx | Peticiones de cualquiera | Todo lo que llega es hostil |
| F2 | Nginx → API | Peticiones ya filtradas | Nginx puede fallar o desconfigurarse: la API repite los controles críticos (tamaño del body, cabeceras) |
| F3 | API → BD | SQL como `kotaro_app` | La API puede tener un bug o una inyección: la BD limita lo que puede hacer (privilegios por columna, RLS, triggers) |
| F4 | Servidor → sitio externo | Respaldos | El sitio externo no es confiable: recibe solo datos cifrados |
| F5 | Repositorio y CI → servidor | Código, dependencias, imágenes | Una dependencia puede ser vulnerable o maliciosa |
| F6 | BD → SIEM | Copia de la bitácora | El SIEM no confía en la BD: verifica su integridad y conserva su propia copia |

**Activos**: credenciales (hashes, secretos TOTP), sesiones (JWT, refresh tokens), libros y sus secretos, la bitácora (evidencia y datos personales: IPs), los respaldos, y los secretos del sistema (`JWT_SECRET`, `DATA_ENCRYPTION_KEY`, llave de age, contraseñas de la BD).

## 2. Amenazas por categoría

Estado: ✅ mitigada y probada · 🟡 mitigada en parte (riesgo residual documentado).

### S · Suplantación (Spoofing)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Adivinar contraseñas (fuerza bruta, relleno de credenciales) | argon2id; 5/min por IP y por username; bloqueo progresivo de cuenta (1, 5, 15 min); Nginx 30/min por IP | `test_security_limits.py`, k6 `login_bruteforce.js`, simulacro [SIM-2026-002](simulacros/2026-11-28-fuerza-bruta.md) | ✅ |
| Robar la contraseña de un admin | MFA TOTP obligatorio para admins, exigido por la BD (trigger) | `test_mfa.py` | ✅ |
| Repetir un código TOTP interceptado | `totp_last_step`: cada paso de tiempo se acepta una sola vez | `test_mfa.py` | ✅ |
| Forjar un JWT (`alg: none`, otra llave, otro `aud`/`iss`) | HS256 fijo, `aud`, `iss`, `exp` y `type` verificados; secreto ≥ 32 bytes o la app no arranca | `forge_token` en `test_security_auth.py` | ✅ |
| Usar un refresh token robado | Rotación con detección de reuso y **contención automática**: la BD corta todas las sesiones de la cuenta, también el access token del atacante ([ADR-014](adr/014-contencion-automatica-del-reuso.md)) | `test_security_auth.py`, simulacro [SIM-2026-001](simulacros/2026-11-28-robo-de-sesion.md) repetido | ✅ |
| Enumerar usuarios por el login | Mismo mensaje y mismo coste (hash ficticio) exista o no el usuario | `test_security_auth.py` | ✅ |

### T · Manipulación (Tampering)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Inyección SQL | ORM con parámetros; además, `kotaro_app` no puede crear, borrar tablas ni leer la bitácora | `test_db_privileges.py`, Semgrep | ✅ |
| Mass assignment (hacerse admin al registrarse) | Pydantic `extra="forbid"` y `kotaro_app` sin permiso sobre `users.role` | `test_security_access.py`, `test_db_privileges.py` | ✅ |
| Modificar libros ajenos (BOLA) | Filtro por dueño en la API **y** RLS en la BD | `test_security_access.py`, `test_rls_*` | ✅ |
| Alterar o borrar la bitácora para ocultar un ataque | Triggers de solo inserción, también para el owner; la purga solo alcanza eventos de > 180 días y queda registrada | `test_db_privileges.py`, `test_retention.py` | ✅ |
| Alterar un secreto cifrado o copiarlo a otro libro | AES-256-GCM con AAD = propósito + id de la fila + versión de llave | `test_book_encryption.py` | ✅ |
| Alterar un respaldo | SHA-256 por respaldo, cifrado autenticado de age, restauración verificada en cada push | `restore-test.sh`, job e2e del CI | ✅ |
| Dependencia o imagen comprometida | Versiones fijadas, acciones de GitHub fijadas por SHA, `pip-audit`, Trivy | CI (`deps`, `image`) | 🟡 no hay firma ni SBOM de las imágenes |

### R · Repudio (Repudiation)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Un usuario o admin niega haber hecho algo | Bitácora inmutable con usuario, IP, ruta y hora, copiada al SIEM; `request_id` igual en Nginx, API y respuesta | `test_security_limits.py`, logs JSON | ✅ |
| El operador borra evidencia | Ni `kotaro_owner` puede editar la bitácora; la purga deja un evento `events_purged`. Si desactiva los triggers y borra o edita eventos, el SIEM lo detecta (alerta crítica) y su copia conserva los originales | `test_retention.py`, `test_siem_shipper.py`, `scripts/siem/test-alerts.sh` | ✅ |

### I · Divulgación de información (Information disclosure)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Ver datos de otros usuarios (BOLA / BOPLA) | Propiedad en cada endpoint, RLS, respuestas con esquema de salida (sin `password_hash` ni campos internos) | `test_security_access.py` | ✅ |
| Escuchar el tráfico | TLS 1.2/1.3 con HSTS; la API no está publicada fuera de la red interna | `nginx.conf`, ZAP | ✅ |
| Fuga en errores o trazas | Manejador global: JSON genérico con `request_id`, sin trazas | `test_unexpected.py` | ✅ |
| Secretos en el repositorio | `.gitignore`, gitleaks en todo el historial y `pre-commit` | CI (`secrets`) | ✅ |
| Robo de la BD o de un respaldo | Respaldos cifrados con age; secretos de libros y TOTP cifrados con una llave que la BD no tiene | `test_book_encryption.py`, [`respaldos.md`](respaldos.md) | ✅ |
| Conservar datos personales (IPs) sin necesidad | Retención de 180 días en la bitácora; los respaldos los conservan ≤ 7 días más | `test_retention.py`, `scripts/maintenance.sh` | ✅ |

### D · Denegación de servicio (Denial of service)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Inundar la API desde una IP | Nginx 10 r/s por IP; Flask-Limiter; body ≤ 16 KB; paginación con tamaño máximo | `audits/stress.sh`, [`pruebas-estres.md`](pruebas-estres.md) | ✅ |
| Saturar el login (argon2 es costoso) desde muchas IPs | Límite por username y bloqueo de cuenta; alerta `AtaqueDistribuido` en el SIEM | Hallazgo C1 de [`pruebas-estres.md`](pruebas-estres.md) | 🟡 falta un límite global de logins por segundo |
| Bloquear la cuenta de la víctima a propósito | El bloqueo es temporal (máx. 15 min) | Simulacro SIM-2026-002 (L4) | 🟡 riesgo aceptado; mitigación futura: CAPTCHA o MFA tras varios fallos |
| Payloads patológicos (ReDoS, NUL, JSON enorme) | Validación con Pydantic sin regex propias, validador de NUL, límites de tamaño | `test_unexpected.py` | ✅ |
| Caída de la BD | 503 con `Retry-After`, `/health/ready`, respaldo restaurable | `audits/resilience.sh` | ✅ |
| Cegar la detección (tumbar el colector o el shipper) | Alerta `SIEMSinDatos` si falta el heartbeat 2 min; el shipper reintenta sin perder eventos (cursor en disco) | `test_siem_shipper.py` | ✅ |

### E · Elevación de privilegios (Elevation of privilege)

| Amenaza | Control | Prueba / evidencia | Estado |
|---|---|---|---|
| Un usuario llama endpoints de admin (BFLA) | `@require_admin` con sesión que haya pasado por el MFA (`amr` incluye `otp`) | `test_security_access.py`, `test_mfa.py` | ✅ |
| Un admin sin MFA, o quedarse sin admins | Triggers: admin ⇒ MFA activo; nunca se degrada al último admin | `test_mfa.py`, `test_db_privileges.py` | ✅ |
| Escalar desde la API comprometida a la BD | `kotaro_app` sin DDL, sin leer la bitácora, sin escribir `role`; funciones con `search_path` fijo | `test_db_privileges.py` | ✅ |
| Escapar del contenedor | Imágenes sin root (API, Nginx y BD, sin `gosu`); servicios con `read_only`, `cap_drop: ALL` y `no-new-privileges` (ancla `x-hardening` de `docker-compose.yml`) | Trivy (imagen y Dockerfile) | ✅ |

## 3. Riesgos residuales

| # | Riesgo | Decisión | Seguimiento |
|---|---|---|---|
| R1 | ~~El access token de un atacante sobrevive hasta 15 min a la detección de un reuso~~ | **Cerrado** con la contención automática ([ADR-014](adr/014-contencion-automatica-del-reuso.md)): 401 en el mismo instante | Costo aceptado: la víctima vuelve a iniciar sesión |
| R2 | El login se satura con un ataque distribuido (C1) | Aceptado para un solo servidor | Límite global en Nginx y más capacidad |
| R3 | El bloqueo de cuenta deja fuera al dueño | Aceptado: es temporal | CAPTCHA o MFA tras varios fallos |
| R4 | ~~El owner podría quitar el trigger de la bitácora~~ | **Mitigado** con el SIEM ([ADR-013](adr/013-siem-loki-vector-alertmanager.md)): detección en ≤ 30 s y copia externa | Residual: root en el host podría borrar también Loki → enviar a un SIEM en otra máquina |
| R5 | Sin firma ni SBOM de las imágenes | Aceptado para el alcance actual | Cosign + SBOM de Trivy en el CI |
| R6 | El rate limiting vive en memoria: un solo worker y se reinicia con la API | Aceptado para el alcance actual ([ADR-012](adr/012-rate-limiting-en-memoria.md)) | Redis si se escala a varios workers |
