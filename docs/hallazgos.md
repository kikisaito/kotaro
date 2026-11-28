# Hallazgos: antes y después

Hallazgos de VAmPI (el "antes") mapeados al [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), con la evidencia que los reproduce y el control de la versión endurecida que los cierra.

- **Evidencia**: la prueba que lo demuestra. `S#` son pruebas de la colección de Newman ([`tests/postman/`](../tests/postman/)); `k6` es [`tests/k6/login_bruteforce.js`](../tests/k6/login_bruteforce.js). Los resultados crudos están en [`audits/before/`](../audits/before/) y [`audits/after/`](../audits/after/).
- **Severidad**: cualitativa, según impacto y facilidad de explotación en este contexto (sin auth, un solo request, toma de cuenta = Crítica).
- **Inyección**: en el Top 10 de 2023 la inyección dejó de ser una categoría propia. El SQLi se mapea a **API8:2023 (Security Misconfiguration)**, que cubre la falta de validación y parametrización, con la nota correspondiente.
- Las métricas agregadas (Newman, k6, ZAP, Nuclei, Semgrep) están en [`metricas.md`](metricas.md).

## Tabla de hallazgos

| # | Hallazgo en VAmPI | OWASP 2023 | Severidad | Evidencia (antes) | Control en la versión endurecida | Paso | Después |
|---|---|---|---|---|---|---|---|
| H1 | Cualquier usuario cambia la **contraseña de otro** (toma de cuenta) | API1 | Crítica | S6: 204 | Solo el propio usuario (403) y exige la contraseña actual | 2.8 | ✅ S6: 403 |
| H2 | `GET /users/v1/_debug` sin auth devuelve **todas las contraseñas en texto plano** y el flag admin | API3 / API9 | Crítica | S1 | Endpoint eliminado (404 para todos los métodos) | 2.8 | ✅ S1: 404 |
| H3 | **Mass assignment**: `"admin": true` en el registro crea un administrador | API3 | Crítica | S7: `/me` → `admin: true` | `extra="forbid"` (422) y `kotaro_app` sin permiso de escritura sobre `role` | 2.4, 1.3 | ✅ S7: 422 |
| H4 | **Inyección SQL** en `GET /users/v1/{username}` (SQL concatenado; la traza y la consulta salen en la respuesta) | API8 (inyección) | Crítica | S9: 500 con el SQL | Solo ORM / consultas parametrizadas; validación del username; `kotaro_app` sin DDL | 2.2, 2.8 | ✅ S9: 404 sin SQL |
| H5 | Cualquier usuario autenticado **lee el secreto de libros ajenos** | API1 | Alta | S4: 200 con el secreto | Filtro por dueño en la API + **Row-Level Security** en la BD; 404 idéntico a un libro inexistente | 2.9, 1.2 | ✅ S4: 404 |
| H6 | Cualquier usuario cambia el **email de otro** | API1 | Alta | S5: 204 | Solo el propio usuario (403) | 2.8 | ✅ S5: 403 |
| H7 | Un usuario que se hizo admin por H3 **borra usuarios** | API5 | Alta | S12: 200 | `@require_admin` con el rol leído de la BD; el registro no puede dar el rol | 2.7 | ✅ S12: 401/403 |
| H8 | **Sin límite de intentos** en el login: fuerza bruta ilimitada | API4 / API2 | Alta | k6: 20 de 20 intentos evaluados (con y sin rotar IPs); S13 | 5/min por IP y por username + bloqueo progresivo en la BD (1, 5, 15 min); Nginx limita ráfagas | 2.12, 3 | ✅ k6: 429 desde el intento 6, también rotando IPs |
| H9 | Contraseñas **almacenadas en texto plano** | API2 | Alta | S1 (las devuelve `_debug`) | argon2id; un `CHECK` en la BD rechaza cualquier otra cosa | 2.4, 1.2 | ✅ |
| H10 | `GET /createdb` sin auth **reinicia y repuebla la BD** | API9 / API5 | Alta | Inventario (0.3) | No existe; el seed es un script que corre `kotaro_owner` | 1.4 | ✅ 404 |
| H11 | El login **revela si el usuario existe** (mensajes distintos) | API2 | Media | S8: "Username does not exist" vs "Password is not correct" | Mismo 401 y mismo mensaje; hash falso para igualar el tiempo; 429 también para usuarios inexistentes | 2.5, 2.12 | ✅ S8 |
| H12 | `GET /users/v1` sin auth expone **usernames y emails** de todos | API3 | Media | S2 | Requiere auth, paginado y solo `username` | 2.8 | ✅ S2: 401 |
| H13 | **Trazas, rutas y SQL** en las respuestas de error (modo debug de Werkzeug) | API8 | Media | S9; Nuclei: `werkzeug-debugger-detect` | Manejador global: JSON genérico con `request_id`; la traza solo va al log | 2.11 | ✅ S9, S10 |
| H14 | **Sin TLS**: credenciales y tokens viajan en claro | API8 | Media | Inventario (HTTP en :5000) | Nginx con TLS 1.2/1.3, HSTS; HTTP plano → 301 | 3 | ✅ |
| H15 | **Sin cabeceras de seguridad** y versión del servidor expuesta (`Werkzeug/2.2.3 Python/3.11.15`) | API8 | Baja | S11; ZAP (3 avisos); Nuclei (10 cabeceras faltantes) | CSP, nosniff, no-store, DENY, no-referrer, HSTS; `server_tokens off` | 2.13, 3 | ✅ S11 |
| H16 | `GET /books/v1` sin auth lista títulos y dueños de todos los libros | API3 | Baja | S3 | Requiere auth; lista solo los libros propios, sin `secret` | 2.9 | ✅ S3: 401 |
| H17 | Validación de email con una **regex propia** (riesgo de ReDoS) | API4 | Media | Inventario (no reproducido) | `EmailStr` (email-validator), sin regex propia; body máximo 16 KB | 2.8, 2.10 | ✅ (prueba `test_email_regex_dos_payload_is_rejected_fast`) |
| H18 | **Secreto de firma de JWT hardcodeado** en el código (`SECRET_KEY = 'random'`): cualquiera que lea el repo puede forjar tokens | API2 / API8 | Crítica | Semgrep: `avoid_hardcoded_config_SECRET_KEY` (`config.py:13`) | `JWT_SECRET` solo desde el entorno; la app no arranca si falta o tiene menos de 32 caracteres | 2.1 | ✅ Semgrep: 0 |
| H19 | El contenedor corre **como root** | API8 | Media | Semgrep: `missing-user` (`Dockerfile`) | Usuario sin privilegios (uid 10001), sin capacidades, FS de solo lectura; Nginx sin root | 2, 3 | ✅ Semgrep: 0 |

## Qué no detectan los escáneres

Los escáneres automáticos **no detectaron ninguno de los hallazgos críticos de lógica**:

- **BOLA y mass assignment** (H1, H3, H5, H6): para verlos hay que entender que existen dos usuarios y que uno no debería tocar los datos del otro. Ningún escáner lo modela.
- **El SQLi de VAmPI** (H4): ZAP sin autenticación no lo marcó, y Semgrep tampoco, porque la consulta se arma en una variable intermedia (`user_query = f"..."` y luego `execute(text(user_query))`), patrón que las reglas comunitarias no siguen.
- **La fuerza bruta** (H8) y la **enumeración de usuarios** (H11).

Por eso la métrica principal es la colección de Newman, que modela al atacante y a la víctima. Los escáneres complementan: cabeceras, versiones expuestas, modo debug, secretos hardcodeados y configuración del contenedor.

## Clasificación de los hallazgos de los escáneres en la versión endurecida

| Herramienta | Hallazgo | Clasificación |
|---|---|---|
| Semgrep | `directly-returned-format-string` en `app/security/ratelimit.py` | **Falso positivo**: es la función que arma la clave del rate limiter, no una ruta de Flask; la cadena nunca llega al cliente. |
| Semgrep | `avoid_hardcoded_config_TESTING` en `app/__init__.py` | **Aceptado**: fija `TESTING=False` a propósito, como valor seguro; no es un secreto. |
| Nuclei | `weak-hsts-detect` | **Aceptado en local**: `max-age=300` es deliberado para no fijar HSTS en todo `localhost` (ver Fase 3). En producción: `max-age=31536000; includeSubDomains`. |
| Nuclei | `tech-detect` / `waf-detect` (nginx) | **Informativo**: identifica que hay un Nginx delante, sin versión. |

Los resultados completos y su conteo están en [`metricas.md`](metricas.md).

## Controles adicionales (no corresponden a un hallazgo de VAmPI)

| Control | Riesgo que mitiga | Paso |
|---|---|---|
| JWT HS256 de 15 min con algoritmo, emisor, audiencia y tipo obligatorios (rechaza `alg: none`, HS512, otra clave) | API2 | 2.5 |
| Refresh tokens rotatorios con **detección de reuso** y contención automática (corta todas las sesiones de la cuenta, también los access tokens; ADR-014) | API2 | 2.6 |
| Tokens anteriores a un cambio de contraseña dejan de servir; cambiarla revoca las sesiones | API2 | 2.7, 2.8 |
| El usuario y su rol se leen de la BD en cada petición (un token de un usuario borrado no sirve) | API5 | 2.7 |
| Rate limiting global por usuario (100/min) | API4 | 2.12 |
| CORS con lista blanca, sin credenciales | API8 | 2.13 |
| Bitácora de eventos de seguridad de solo inserción + logs JSON sin secretos | Detección y respuesta | 2.14 |
| Contenedores sin root, sin capacidades y con FS de solo lectura; solo Nginx publica un puerto (127.0.0.1) | API8 | 2, 3 |
| Usuario de BD con privilegios mínimos (sin DDL, columna por columna) | API8 / impacto de una inyección | 1.3 |

## Limitaciones de la auditoría

- **ZAP y Nuclei corren sin autenticación** en ambas fases, con los mismos parámetros. En la versión endurecida casi todos los endpoints responden 401, así que el escaneo autenticado queda como trabajo futuro. El JWT de VAmPI dura 60 s, menos que un escaneo activo.
- La colección de Newman corre como una sola IP: en la endurecida, sus 5 logins agotan la cuota por minuto, y por eso la prueba de fuerza bruta (S13) ve 429 desde el primer intento. El conteo exacto de intentos antes del bloqueo lo da k6.
- VAmPI responde **200** incluso a los logins fallidos; k6 cuenta como "evaluado" todo lo que no es 429.
- Severidades cualitativas, no CVSS.
- Fuera de alcance (trabajo futuro): API6 (flujos de negocio sensibles), API7 (SSRF: la API no hace peticiones salientes), API10, y la rotación de secretos.
