# Reporte: hardening de una API REST

**Proyecto kotaro** · VAmPI (vulnerable a propósito) frente a una versión endurecida propia con los mismos endpoints.

## 1. Resumen

Se tomó [VAmPI](https://github.com/erev0s/VAmPI), una API deliberadamente vulnerable, como línea base, y se construyó desde cero una versión endurecida en Flask que expone **los mismos endpoints con el mismo contrato**. Así las mismas pruebas corren contra las dos versiones, cambiando solo la URL base.

| Resultado | Antes (VAmPI) | Después |
|---|---|---|
| Pruebas de seguridad de Newman (métrica principal) | 1/14 | **14/14** |
| Ataques BOLA bloqueados | 0/3 | **3/3** |
| Intentos de login evaluados antes de frenar la fuerza bruta (k6) | 20 de 20, nunca frena | **5**, también rotando IPs |
| Ataques de la demo resistidos | 0/8 | **8/8** |
| Hallazgos ZAP / Nuclei / Semgrep | 7 / 13 / 7 (3 ERROR) | 3 / 3 / 2, todos informativos, aceptados o falsos positivos |
| Pruebas funcionales (regresión) | 7/7 | 7/7 |

Se identificaron **19 hallazgos** en VAmPI, 5 de ellos críticos (toma de cuenta por BOLA, contraseñas expuestas, mass assignment, inyección SQL y secreto de JWT hardcodeado). Todos están cerrados en la versión endurecida, y **ninguno de los críticos de lógica lo detectó un escáner automático**.

## 2. Objetivo y alcance

- **Objetivo**: demostrar, con métricas reproducibles, que un conjunto de controles cierra los riesgos del [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) presentes en VAmPI, sin romper la funcionalidad.
- **Alcance**: los 14 endpoints de VAmPI (inventario en [`inventario.md`](inventario.md)), la base de datos, el gateway y el pipeline de CI.
- **Fuera de alcance**: API6 (flujos de negocio sensibles), API7 (SSRF: la API no hace peticiones salientes) y API10, más allá de lo que cubren los controles generales.

## 3. Metodología

1. **Línea base intacta**: VAmPI corre sin modificaciones, en modo vulnerable, con la imagen fijada por digest y el código clonado en el mismo commit (`f16052d`).
2. **Inventario verificado**: cada endpoint de la especificación OpenAPI se probó a mano y se documentó con su riesgo ([`inventario.md`](inventario.md)).
3. **Versión endurecida construida desde la BD**: primero el esquema, los roles y los privilegios; después la API; al final el gateway.
4. **Contrato compartido**: la versión endurecida respeta los nombres de campo de VAmPI (`auth_token`, `book_title`, `Books`…), así que una misma colección de pruebas sirve para las dos.
5. **Mismas herramientas, mismas versiones, mismos parámetros**: [`audits/run.sh`](../audits/run.sh) corre Newman, k6, Semgrep, ZAP y Nuclei en contenedores unidos a la red de cada versión, con las imágenes registradas por digest en `audits/<fase>/VERSIONS.md`.
6. **Newman como métrica principal**: los escáneres casi no detectan BOLA ni mass assignment, porque no saben que hay dos usuarios. La colección modela a un atacante y a una víctima, y cada prueba `[SEC]` afirma el resultado seguro: contra VAmPI fallan, y ese número es la métrica del "antes".
7. **Verificación continua**: 143 pruebas de pytest contra PostgreSQL real y un CI que repite la auditoría en cada push.

## 4. Arquitectura

```
            ┌──────────────────────────┐
 Pruebas ──▶│ VAmPI vulnerable :5000   │  (SQLite interno, sin tocar)
 (Newman,   └──────────────────────────┘
  k6, ZAP)  ┌──────────┐   ┌─────────────────────┐   ┌──────────────┐
         ──▶│ Nginx    │──▶│ API endurecida      │──▶│ PostgreSQL   │
            │ :8443 TLS│   │ Flask + Gunicorn    │   │ (red interna)│
            └──────────┘   └─────────────────────┘   └──────────────┘
```

Defensa en profundidad: cada control importante existe en al menos dos capas.

| Riesgo | Gateway (Nginx) | API (Flask) | Base de datos (PostgreSQL) |
|---|---|---|---|
| BOLA | — | Filtro por dueño en cada consulta; 403/404 | **Row-Level Security** por `app.user_id` |
| Mass assignment / escalada | — | `extra="forbid"` en Pydantic | `kotaro_app` **sin permiso** sobre la columna `role` |
| Fuerza bruta / abuso | `limit_req` por IP | 5/min por IP y por username; 100/min por usuario | Bloqueo progresivo atómico (1, 5, 15 min) |
| Datos inválidos | Body máximo 16 KB | Validación estricta, body 16 KB, paginación ≤ 50 | `CHECK`s y longitudes máximas |
| Inyección | — | Solo ORM y parámetros | Usuario sin DDL, `statement_timeout` |
| Configuración | TLS 1.2+, HSTS, cabeceras, sin versión | Cabeceras de respaldo, errores genéricos | Esquema `public` cerrado, SCRAM |

Solo Nginx publica un puerto, y solo en `127.0.0.1:8443`. La API y la BD viven en una red interna sin salida a internet. Todos los contenedores corren sin root, sin capacidades y con el sistema de archivos de solo lectura.

## 5. Hallazgos del "antes"

El detalle de los 19 hallazgos, con su evidencia y el control que los cierra, está en [`hallazgos.md`](hallazgos.md). Los críticos:

| # | Hallazgo | OWASP 2023 |
|---|---|---|
| H1 | Cualquier usuario cambia la contraseña de otro (toma de cuenta) | API1 |
| H2 | `/users/v1/_debug` sin auth devuelve todas las contraseñas en texto plano | API3 / API9 |
| H3 | `"admin": true` en el registro crea un administrador | API3 |
| H4 | Inyección SQL en `GET /users/v1/{username}`, con el SQL y la traza en la respuesta | API8 (inyección) |
| H18 | Secreto de firma de JWT hardcodeado (`'random'`): cualquiera puede forjar tokens | API2 / API8 |

## 6. Controles implementados

Cada control referencia el paso de [`PLAN.md`](../PLAN.md) donde se implementó.

| Área | Controles | Paso |
|---|---|---|
| **Base de datos** | Esquema `kotaro`; UUID; `CHECK`s; roles `kotaro_owner` / `kotaro_app` / `kotaro_auditor` con privilegios columna por columna; RLS en `books`; triggers de integridad (dueño inmutable, último admin protegido, tokens de un solo sentido, revocación al cambiar la contraseña); funciones atómicas para el login y la rotación de tokens; bitácora de solo inserción | 1.2–1.4 |
| **Autenticación** | argon2id; JWT HS256 de 15 min con algoritmo, emisor, audiencia y tipo obligatorios; refresh rotatorio con detección de reuso; mismo 401 y mismo tiempo para usuarios inexistentes; tokens anteriores a un cambio de contraseña inválidos | 2.4–2.6 |
| **Autorización** | `@require_auth` / `@require_admin` con el usuario y el rol leídos de la BD; propiedad en usuarios (403) y libros (404 uniforme); `_debug` y `/createdb` eliminados | 2.7–2.9 |
| **Entrada y errores** | Pydantic `extra="forbid"`; 413/415/422/400; paginación acotada; manejador global con `request_id` y sin trazas | 2.10–2.11 |
| **Abuso** | Rate limiting (Flask-Limiter + Nginx); bloqueo progresivo; IP real con ProxyFix y `X-Forwarded-For` sobrescrito por Nginx | 2.12, 3 |
| **Configuración** | Cabeceras (CSP, HSTS, nosniff, DENY, COOP/COEP, Permissions-Policy…); CORS con lista blanca; TLS 1.2/1.3; contenedores endurecidos; secretos solo en `.env` | 2.13, 3 |
| **Observabilidad** | Logs JSON con `request_id` compartido entre Nginx y la app; eventos de seguridad en stdout y en la bitácora, sin secretos | 2.14 |

## 7. Métricas comparadas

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

## 8. Verificación continua

- **pytest**: 143 pruebas (funcionales, de autenticación, de autorización, de límites, de cabeceras y de privilegios de la BD) contra una PostgreSQL efímera con el mismo `01_init.sql`. Cobertura del 98 %, con umbral del 80 % y `filterwarnings = error`.
- **CI** ([`.github/workflows/security.yml`](../.github/workflows/security.yml)): Semgrep, pytest y un job que levanta el stack completo y repite la auditoría (Newman, k6, Semgrep, ZAP). [`audits/check.py`](../audits/check.py) lo hace fallar si alguna prueba de seguridad no pasa. Pasó en verde al primer intento en GitHub.

## 9. Lecciones aprendidas

- **Los escáneres no ven la lógica.** ZAP, Nuclei y Semgrep no detectaron BOLA, mass assignment, la fuerza bruta, la enumeración ni el SQLi de VAmPI (este último, porque la consulta pasa por una variable intermedia). Sin una colección que modele atacante y víctima, la versión vulnerable habría parecido casi limpia.
- **Los privilegios mínimos se notan en el código.** Que `kotaro_app` tenga permisos columna por columna obligó a escribir los `INSERT` y `UPDATE` de forma explícita: el ORM incluía columnas no asignadas y la BD lo rechazaba. Es justo el comportamiento buscado, y lo hizo visible desde el primer día.
- **Los detalles del driver importan.** El dialecto psycopg añade casts `::VARCHAR`, que habrían vuelto sensibles a mayúsculas las comparaciones con `citext` y rompían las llamadas a funciones con `INET`. Las pruebas contra una BD real lo detectaron; con mocks habría pasado inadvertido.
- **Un trigger de solo inserción puede romper una clave foránea.** La bitácora inmutable bloqueaba el `ON DELETE SET NULL`, así que no se podía borrar ningún usuario con eventos. Se resolvió permitiendo solo esa acción, y quedó cubierto por una prueba.
- **Medir la fuerza bruta requiere aislar la medición.** Con un límite de 5 logins por minuto, las propias herramientas de prueba se frenaban entre sí; el script de auditoría espera a que venza la ventana entre herramientas.

## 10. Limitaciones

- ZAP y Nuclei corrieron **sin autenticación** en las dos fases (mismos parámetros). El JWT de VAmPI dura 60 s, menos que un escaneo activo.
- La colección de Newman y la demo corren desde una sola IP: en la endurecida, sus logins legítimos agotan la cuota y la prueba de fuerza bruta ve 429 desde el primer intento. El conteo exacto lo da k6.
- El rate limiting usa memoria local (`memory://`) con un solo worker de Gunicorn; no escala horizontalmente sin Redis.
- El certificado es autofirmado y HSTS tiene `max-age=300` en local, de forma deliberada.
- El bloqueo por username permite que un atacante bloquee la cuenta de otro (DoS de cuenta); se mitiga con bloqueos cortos y crecientes.
- Las severidades son cualitativas, no CVSS.

## 11. Trabajo futuro

- Escaneo autenticado con ZAP (replacer de `Authorization` con un token renovado durante el escaneo).
- Redis para el rate limiting y más de un worker o réplica.
- MFA o CAPTCHA tras varios fallos, para cerrar el DoS de cuenta.
- Rotación de `JWT_SECRET` con `kid` y varias claves activas; secretos en un gestor (Vault, SOPS).
- Revocación inmediata de access tokens (lista de `jti` revocados) además de su vida corta.
- API6 y API7 si la API crece (flujos de negocio, peticiones salientes).
- Certificados reales (ACME) y HSTS de producción.

## 12. Cómo reproducir

```bash
# Versión vulnerable
docker compose -f vulnerable/docker-compose.yml up -d

# Versión endurecida
python scripts/gen-env.py && bash nginx/gen-dev-cert.sh
docker compose up -d --build --wait && docker compose run --rm seed

# Pruebas, demo y auditoría
docker compose --profile test run --rm --build tests
python tests/demo.py
bash audits/run.sh before && bash audits/run.sh after
python audits/summarize.py --write
```
