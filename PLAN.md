# Plan paso a paso: Hardening de API REST (proyecto kotaro)

> **Etapa completada.** Este plan (fases 0–6) está terminado. El objetivo actual del proyecto, auditar APIs externas y entregar recomendaciones de hardening, está en [`PLAN-plataforma.md`](PLAN-plataforma.md). Lo construido aquí pasa a ser la base de la plataforma y su laboratorio de validación.

Este plan arranca con la carpeta vacía y avanza en orden: preparación, **base de datos**, **backend**, gateway, auditorías, CI y entrega. Cada paso termina con un **✅ Hecho cuando**, para que sepas si puedes avanzar al siguiente.

## Enfoque general

- **Versión vulnerable (el "antes")**: VAmPI tal cual, sin tocarla, en modo vulnerable. Es la línea base.
- **Versión endurecida (el "después")**: un backend propio en Flask que expone **los mismos endpoints que VAmPI**, con la misma especificación OpenAPI, pero construido seguro desde la BD. Así:
  - Las mismas pruebas (Newman, k6, ZAP) corren contra ambas versiones sin cambios, solo cambia la URL base.
  - Queda claro que la versión endurecida es trabajo tuyo y no el modo seguro que trae VAmPI.

### Contrato compartido (para que la misma colección sirva en ambas)

"Sin cambios" significa la misma colección de Newman y los mismos scripts, con un environment por versión. Para lograrlo:

- La versión endurecida **respeta los nombres de campo de VAmPI**. Por ejemplo, el login devuelve `auth_token` (el access token) y además `refresh_token`. Confírmalos contra la especificación descargada en la Fase 0.3.
- Las pruebas **no dependen de `/createdb`**. Cada corrida registra sus propios usuarios con nombres únicos (`{{$timestamp}}`) y contraseñas de 12 caracteres o más, que valen en ambas versiones.
- Cada prueba de seguridad afirma el **resultado seguro** (por ejemplo, "Alice no ve el secreto de Bob"). Contra VAmPI esas pruebas fallan, y ese número de fallos es la métrica del "antes".
- Las pruebas funcionales que dependan de un cambio de contrato deliberado (auth en `GET /users/v1`, paginación) llevan un flag del environment (`expects_auth`, etc.) en lugar de dos colecciones distintas.
- TLS: Newman corre con `--insecure` o, mejor, con `NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"`.

```
            ┌──────────────────────────┐
 Pruebas ──▶│ VAmPI vulnerable :5000   │  (SQLite interno, sin tocar)
 (Newman,   └──────────────────────────┘
  k6, ZAP)  ┌──────────┐   ┌─────────────────────┐   ┌──────────────┐
         ──▶│ Nginx    │──▶│ API endurecida      │──▶│ PostgreSQL   │
            │ :8443 TLS│   │ Flask + Gunicorn    │   │ (red interna)│
            └──────────┘   └─────────────────────┘   └──────────────┘
```

---

## Fase 0: Preparación (día 1, mañana)

### 0.1 Instalar herramientas

| Herramienta | Para qué | Verificar con |
|---|---|---|
| Docker Desktop (con WSL2) | Contenedores | `docker --version` y `docker compose version` |
| Python 3.12 | Backend | `python --version` |
| Git | Control de versiones | `git --version` |
| Node.js + Newman | Correr la colección de Postman en CLI | `npx newman --version` |
| k6 | Pruebas de carga y rate limiting | `k6 version` |
| OWASP ZAP | Escaneo dinámico (vía Docker) | `docker pull zaproxy/zap-stable` |
| Nuclei | Plantillas de exposición | `nuclei -version` |
| Semgrep | Análisis estático | `docker pull semgrep/semgrep` |
| mkcert | Certificados TLS locales | `mkcert -version` |

### 0.2 Crear la estructura del repositorio

```
kotaro/
├── vulnerable/            # docker-compose de VAmPI (solo referencia, no se modifica)
├── hardened/
│   ├── app/               # código del backend endurecido
│   ├── migrations/        # migraciones de Alembic
│   ├── db/                # scripts SQL de roles y permisos
│   ├── tests/             # pytest (unitarias y de integración)
│   ├── Dockerfile
│   └── requirements.txt
├── nginx/                 # nginx.conf y certificados (los certs no se suben)
├── tests/
│   ├── postman/           # colección de seguridad + environments (vuln / hardened)
│   └── k6/                # scripts de fuerza bruta y exceso de peticiones
├── audits/
│   ├── before/            # resultados de ZAP, Nuclei, Semgrep, k6 y Newman sobre VAmPI
│   └── after/             # los mismos resultados sobre la versión endurecida
├── docs/                  # reporte, diagramas, tabla de hallazgos
├── .github/workflows/     # CI
├── docker-compose.yml
├── .env.example
├── .gitignore
├── .gitattributes
└── README.md
```

- `.gitignore`: `.env`, `__pycache__/`, `.venv/`, `nginx/certs/`, `*.pem`.
- `.gitattributes`: `* text=auto eol=lf`. En Windows, evita que los scripts `.sh` y los archivos de configuración se rompan por CRLF dentro de Docker.

✅ **Hecho cuando**: el repo está en GitHub (público, para tener Actions ilimitado) con la estructura vacía y un primer commit.

### 0.3 Levantar VAmPI e inventariar

1. En `vulnerable/docker-compose.yml`, levanta la imagen `erev0s/vampi` con la variable `vulnerable=1` en el puerto 5000.
2. Inicializa su BD con `GET /createdb`.
3. Descarga su especificación OpenAPI y guárdala en `docs/openapi-vampi.yml`. Sale del repo de VAmPI (carpeta `openapi_specs/`) o de la que sirve el propio contenedor. Anota el commit o el tag de la imagen que usaste.
4. Clona el código de VAmPI **en ese mismo commit** dentro de `audits/before/vampi-src/` (ignorado por git) para pasarle Semgrep en la Fase 4.1.
5. Llena la tabla de inventario en `docs/inventario.md`. Incluye también `/createdb` y cualquier endpoint de la especificación que no esté aquí. Confírmala contra la especificación real, porque esta lista es de referencia:

| Método | Ruta | Auth | Datos sensibles | Riesgo esperado |
|---|---|---|---|---|
| GET | /users/v1 | No | usernames, emails | API3 exposición |
| GET | /users/v1/_debug | No | **contraseñas** | API3 / API9 |
| POST | /users/v1/register | No | password | API3 mass assignment (`admin`) |
| POST | /users/v1/login | No | credenciales | API2 / API4 fuerza bruta, enumeración |
| GET | /users/v1/{username} | No | email | SQLi |
| PUT | /users/v1/{username}/email | Sí | email | API1 / regex DoS |
| PUT | /users/v1/{username}/password | Sí | password | **API1 BOLA** |
| DELETE | /users/v1/{username} | Sí (admin) | — | API5 |
| GET | /books/v1 | No | — | — |
| POST | /books/v1 | Sí | secret | — |
| GET | /books/v1/{book_title} | Sí | **secret de otros** | **API1 BOLA** |

✅ **Hecho cuando**: VAmPI responde en `http://localhost:5000`, el inventario está completo y la especificación está guardada.

> Desde aquí puedes correr las **auditorías del "antes"** (Fase 4.1) en paralelo, porque VAmPI ya no va a cambiar.

---

## Fase 1: Base de datos (día 1, tarde)

La BD es la primera línea de defensa: la propiedad de cada recurso, el estado de los tokens y los mínimos privilegios se definen aquí.

### 1.1 Levantar PostgreSQL en Docker

En el [`docker-compose.yml`](docker-compose.yml) raíz, servicio `db`:

- Imagen `postgres:16-alpine`.
- Credenciales tomadas de `.env` (nunca escritas en el compose). El contenedor recibe **solo** las variables de la BD, no todo el `.env`.
- **Sin publicar el puerto**: la BD vive en la red interna `backend` (`internal: true`). Además, el 5432 del host suele estar ocupado por un PostgreSQL local.
- Autenticación `scram-sha-256` también para conexiones locales (sin `trust`).
- Volumen nombrado para los datos y `healthcheck` con `pg_isready`.

[`.env.example`](.env.example) separa tres identidades:

```env
POSTGRES_DB=kotaro
POSTGRES_USER=postgres_admin        # superusuario de arranque: solo corre 01_init.sql
POSTGRES_PASSWORD=...
OWNER_DB_PASSWORD=...               # kotaro_owner: migraciones y seed
APP_DB_PASSWORD=...                 # kotaro_app: la API
SEED_ALICE_PASSWORD=...             # usuarios de prueba del seed (>= 12 caracteres)
SEED_BOB_PASSWORD=...
SEED_ADMIN_PASSWORD=...
JWT_SECRET=...
```

Genera los secretos con `python -c "import secrets; print(secrets.token_urlsafe(64))"`. Las contraseñas de la BD deben tener al menos 16 caracteres; si no, `01_init.sql` se niega a correr.

✅ **Hecho cuando**: `docker compose up -d --wait db` levanta sano y `docker compose exec -e PGPASSWORD=... db psql -h 127.0.0.1 -U kotaro_owner -d kotaro -c "select 1"` responde.

### 1.2 Diseñar el esquema

La fuente de verdad es [`hardened/db/01_init.sql`](hardened/db/01_init.sql); el diagrama entidad-relación, las decisiones de diseño y el contraste con el inventario están en [`docs/esquema.md`](docs/esquema.md).

Resumen:

- Todo vive en el esquema **`kotaro`**; `citext` va en el esquema `extensions` y `public` queda cerrado.
- Tablas `users`, `books`, `refresh_tokens` y `security_events`, con UUID, `CHECK`s, longitudes máximas y `citext` en `username` y `email`.
- **Row-Level Security** en `books`: la BD solo devuelve los libros del usuario fijado en `app.user_id`.
- Triggers de integridad: `owner_id` inmutable, transiciones de un solo sentido en los tokens, revocación de sesiones al cambiar contraseña o rol, protección del último admin y bitácora de solo inserción.
- Funciones atómicas para el login (`register_login_failure`, `register_login_success`) y la rotación de tokens (`rotate_refresh_token`), sin condiciones de carrera.

✅ **Hecho cuando**: el diagrama y el esquema están en `docs/` y los revisaste contra el inventario de endpoints.

### 1.3 Roles y privilegios mínimos

También en `01_init.sql`, que se monta en `/docker-entrypoint-initdb.d/` y lee las contraseñas con `\getenv` (psql 15 o superior):

| Rol | Para qué | Puede |
|---|---|---|
| `postgres_admin` | Arranque de la imagen | Superusuario; solo corre el script la primera vez |
| `kotaro_owner` | Migraciones y seed | Dueño del esquema; **no** es superusuario |
| `kotaro_app` | La API | Solo DML columna por columna; sin DDL, sin escribir `role`, sin leer la bitácora |
| `kotaro_auditor` | Reportes | Solo lee `security_events` (grupo sin login) |

- Si alguien logra una inyección, no puede ejecutar `DROP TABLE` ni crear funciones.
- Los permisos son explícitos tabla por tabla: una tabla nueva no queda expuesta a la API hasta que alguien la otorgue a propósito.
- Los scripts de `docker-entrypoint-initdb.d` solo corren con el volumen vacío. Si cambias el script, haz `docker compose down -v`.

✅ **Hecho cuando**: conectado como `kotaro_app`, `CREATE TABLE x(id int);` falla con permiso denegado.

### 1.4 Datos semilla

Script [`hardened/app/seed.py`](hardened/app/seed.py) (no un endpoint como `/createdb`, que en VAmPI es parte del problema). Se corre con `docker compose run --rm seed`:

- Se conecta como `kotaro_owner`, porque `kotaro_app` no puede escribir `role` y por tanto no podría crear al admin.
- `alice` (user), `bob` (user) y `admin` (admin), con contraseñas leídas de `SEED_*_PASSWORD`.
- Dos libros por usuario (`libro-<usuario>-<n>`), con secretos distintos, para probar BOLA.
- Es idempotente y corre en una sola transacción. Nunca imprime contraseñas ni hashes.

✅ **Hecho cuando**: tras correr el seed, hay 3 usuarios y 6 libros, y las contraseñas en la tabla empiezan con `$argon2id$`.

---

## Fase 2: Backend endurecido (días 2 a 4)

### Stack del backend

```
flask==3.*            # framework
gunicorn              # servidor WSGI de producción (nunca el servidor de desarrollo)
sqlalchemy==2.*       # ORM; consultas parametrizadas por defecto (adiós SQLi)
psycopg[binary]==3.*  # driver de PostgreSQL
alembic               # migraciones
pydantic==2.*         # validación de entrada y salida
email-validator       # requerido por EmailStr de Pydantic
pyjwt                 # JWT
argon2-cffi           # hashing de contraseñas
flask-limiter         # rate limiting por usuario e IP
flask-cors            # CORS con lista blanca
python-json-logger    # logs estructurados
pytest                # pruebas
pytest-cov            # cobertura (meta del 80 % en el paso 2.15)
```

Fija las versiones exactas en `requirements.txt` cuando termines de instalar (`pip freeze`).

### Estructura del código

```
hardened/app/
├── __init__.py        # create_app(): registra extensiones, blueprints y manejadores
├── config.py          # lee .env; falla al arrancar si falta un secreto
├── db.py              # engine y sesión de SQLAlchemy
├── models.py          # User, Book, RefreshToken, SecurityEvent
├── schemas.py         # Pydantic: entrada (extra="forbid") y salida
├── security/
│   ├── passwords.py   # argon2: hash, verify, rehash
│   ├── tokens.py      # emitir, verificar, rotar y revocar JWT
│   ├── decorators.py  # @require_auth, @require_admin
│   └── headers.py     # cabeceras de seguridad (respaldo de Nginx)
├── routes/
│   ├── auth.py        # register, login, refresh, logout
│   ├── users.py
│   └── books.py
├── errors.py          # manejador global de errores
├── logging_setup.py   # logger JSON y helper log_security_event()
└── seed.py
```

### Paso 2.1: Esqueleto y configuración

1. Crea el entorno virtual: `python -m venv .venv`, actívalo e instala las dependencias.
2. `config.py`: lee todas las variables de entorno. Si falta `JWT_SECRET`, o mide menos de 32 caracteres, la app **no arranca**.
3. `create_app()` con un endpoint `GET /health` que responde `{"status": "ok"}`.
4. `DEBUG=False` siempre fuera de tu máquina. En Docker, la app corre con Gunicorn.

✅ **Hecho cuando**: `GET /health` responde y la app se niega a arrancar si borras `JWT_SECRET` del `.env`.

### Paso 2.2: Conexión a la BD y modelos

1. `db.py`: engine con la URL de `kotaro_app`, `pool_pre_ping=True` y una sesión por petición (se cierra en `teardown_appcontext`).
2. `models.py`: los modelos de SQLAlchemy reflejan exactamente `01_init.sql`, con `schema="kotaro"` en cada tabla.
3. **Contrato con la BD** (ver `docs/esquema.md`): en cada transacción que toque `books`, ejecuta `SELECT set_config('app.user_id', :uid, true)` antes de cualquier consulta, y usa las funciones `register_login_*` y `rotate_refresh_token` en lugar de escribir esas columnas a mano.
4. **Regla de oro**: cero SQL construido con f-strings o concatenación. Todo pasa por el ORM o por `text()` con parámetros.
5. **Escrituras con `insert()`/`update()` explícitos**, nombrando solo las columnas que `kotaro_app` puede escribir. `session.add()` incluye columnas anulables no asignadas (por ejemplo `locked_until = NULL`) y la BD lo rechaza con "permission denied".
6. `username` y `email` se mapean como `CITEXT`, no `String`: con `String` el dialecto psycopg añade `::VARCHAR` y la comparación deja de ser insensible a mayúsculas.
7. Por la misma razón, los argumentos `INET` y `timestamptz` de las funciones de la BD van tipados (`db.inet()`, `db.timestamptz()`); si no, PostgreSQL no encuentra la función.
8. `security_events` se inserta sin `RETURNING` y sin pedir `nextval()` (`implicit_returning=False` y `FetchedValue()` en el modelo): `kotaro_app` no puede leer la bitácora ni su secuencia.

✅ **Hecho cuando**: desde un shell de Flask puedes consultar los usuarios del seed.

### Paso 2.3: Migraciones con Alembic

1. `alembic init migrations` y configura la URL con `kotaro_owner` y `version_table_schema="kotaro"`.
2. **Primera migración vacía (baseline)**: el esquema inicial ya lo crea `01_init.sql`, así que la revisión `0001_baseline` no hace nada y solo marca el punto de partida. Las migraciones posteriores sí cambian el esquema, y cada tabla nueva lleva sus `GRANT` explícitos a `kotaro_app` (no hay privilegios por defecto para DML).
3. En Docker, un servicio `migrate` corre `alembic upgrade head` antes de que arranque la API (`depends_on` con `condition: service_completed_successfully`).
4. `kotaro_app` no tiene permisos sobre `alembic_version`: la crea `kotaro_owner` y no se otorga a nadie.

✅ **Hecho cuando**: `docker compose down -v && docker compose up` crea la BD desde cero sin pasos manuales.

### Paso 2.4: Contraseñas y registro (cierra el mass assignment de API3)

1. `passwords.py` con argon2id: `hash()`, `verify()` y `check_needs_rehash()`.
2. Esquema de entrada:

```python
class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")   # "admin": true -> 422
    username: constr(pattern=r"^[a-zA-Z0-9_]{3,32}$")
    email: EmailStr
    password: constr(min_length=12, max_length=128)
```

3. El rol **siempre** se asigna en el servidor (`role="user"`), nunca desde el body.
4. Si el usuario o el email ya existen, responde un mensaje genérico, sin decir cuál de los dos está ocupado.

✅ **Hecho cuando**: registrarse con `"admin": true` devuelve 422, y el usuario creado tiene el hash en la BD.

### Paso 2.5: Login y JWT de vida corta (API2)

1. `POST /users/v1/login`:
   - Si el usuario no existe, **igual verifica contra un hash falso**. Así el tiempo de respuesta no revela qué usuarios existen.
   - Mensaje único para cualquier fallo: `"Credenciales inválidas"`.
2. **Access token**: HS256 con `JWT_SECRET`, `exp` a 15 minutos, y claims `sub` (UUID), `role`, `jti`, `iat`, `type="access"`.
3. **Refresh token**: JWT con `type="refresh"`, `jti` y `family_id`. Se guarda su **hash** en `refresh_tokens`.
4. Al verificar: exige `algorithms=["HS256"]` (nunca aceptes `none`), valida `exp` y valida `type`.

✅ **Hecho cuando**: el login devuelve los dos tokens, el access token caduca a los 15 minutos y un token firmado con otra clave, o con `alg: none`, da 401.

### Paso 2.6: Rotación y revocación de refresh tokens

`POST /auth/refresh`:

1. Busca el token por `jti` y compara el hash.
2. Si está **vencido o revocado**: 401.
3. Si **ya fue usado** (`used_at` no es NULL): es un reuso, probablemente un robo. **Revoca toda la familia**, registra el evento `token_reuse` y responde 401.
4. Si es válido: márcalo como usado, emite un nuevo par de tokens con el mismo `family_id` y guarda el nuevo.

`POST /auth/logout`: revoca la familia completa del refresh token actual.

> Si este paso se complica, el plan B es dejar el JWT corto con una clave fuerte, más logout por revocación, y mover la rotación a "trabajo futuro". No te atores aquí.

✅ **Hecho cuando**: usar dos veces el mismo refresh token invalida también el token nuevo.

### Paso 2.7: Decoradores de autorización

```python
@require_auth    # valida el access token y pone g.current_user (cargado desde la BD)
@require_admin   # además exige role == 'admin', leído de la BD y no solo del token
```

Carga el usuario desde la BD en cada petición: si el usuario se borró o perdió el rol de admin, el token deja de servir aunque no haya expirado.

✅ **Hecho cuando**: un endpoint protegido responde 401 sin token, 401 con un token inválido y 403 con un token válido pero sin permisos.

### Paso 2.8: Endpoints de usuarios con propiedad (API1 y API3)

| Endpoint | Regla endurecida |
|---|---|
| `GET /users/v1` | Requiere auth. Salida paginada y **solo `username`** (sin emails). |
| `GET /users/v1/_debug` | **Eliminado** (404). Documéntalo como cierre de API9. |
| `GET /users/v1/{username}` | Requiere auth. Datos completos solo si es el propio usuario o un admin. |
| `PUT /users/v1/{username}/email` | Solo el propio usuario. Valida con `EmailStr`, no con regex propia (evita el regex DoS). |
| `PUT /users/v1/{username}/password` | Solo el propio usuario y **exige la contraseña actual**. Al cambiarla, revoca todos sus refresh tokens. |
| `DELETE /users/v1/{username}` | Solo admin (`@require_admin`). |

Usa un esquema de salida (`UserOut`) que **nunca** incluya `password_hash`, aunque alguien agregue el campo al modelo después.

**Por qué aquí 403 y en libros 404**: los usernames ya son visibles para cualquier usuario autenticado en `GET /users/v1`, así que un 403 no revela nada que no se sepa. Los títulos de libros de otros no son públicos, y ahí un 403 sí confirmaría que el recurso existe. Justifícalo así en el reporte.

✅ **Hecho cuando**: Alice no puede cambiar el email ni la contraseña de Bob (403), y ninguna respuesta contiene `password_hash`.

### Paso 2.9: Endpoints de libros con propiedad (BOLA, API1)

- `GET /books/v1/{book_title}` →
  `select(Book).where(Book.title == title, Book.owner_id == g.current_user.id)`
- Si el libro no existe **o es de otro usuario**, responde **404** en ambos casos. Un 403 confirmaría que el recurso existe.
- `POST /books/v1`: el `owner_id` sale del token, nunca del body (`extra="forbid"`).
- `GET /books/v1`: paginado y sin el campo `secret` en el listado.

✅ **Hecho cuando**: Alice pide el libro de Bob y recibe 404, el mismo resultado que con un libro inexistente.

### Paso 2.10: Validación, tamaños y paginación (API4)

1. Todos los endpoints validan la entrada con Pydantic y `extra="forbid"`. Un error de validación responde 422 con el campo y el motivo, pero sin trazas.
2. `MAX_CONTENT_LENGTH = 16 KB` en Flask (respaldo del `client_max_body_size` de Nginx).
3. Paginación obligatoria: `?page=1&size=20`, con `size` máximo de 50. Valores fuera de rango responden 422.
4. Solo se acepta `Content-Type: application/json` en POST y PUT; otro tipo responde **415**.

✅ **Hecho cuando**: un body de 1 MB da 413, `size=10000` da 422, un campo desconocido da 422 y un body `text/plain` da 415.

### Paso 2.11: Manejo global de errores

`errors.py`:

- `@app.errorhandler(Exception)`: registra la traza completa en el log con un `request_id` y responde `{"error": "Error interno", "request_id": "..."}` con status 500.
- Manejadores para 400, 401, 403, 404, 405, 413, 415, 422 y 429, todos con el mismo formato JSON.
- Quita la cabecera `Server` y cualquier versión de la respuesta.

✅ **Hecho cuando**: provocas una excepción a propósito y la respuesta no trae traza, ruta de archivo ni versión, pero el log sí tiene el detalle.

### Paso 2.12: Rate limiting y bloqueo de login (API4 y fuerza bruta)

1. Flask-Limiter con la clave **por usuario** si hay token, o por IP si no lo hay. Configura `ProxyFix` para leer la IP real que envía Nginx.
2. Límites sugeridos:
   - Login: 5 por minuto por IP **y** por username.
   - Global: 100 por minuto por usuario.
3. **Bloqueo progresivo en la BD**: tras 5 fallos, `locked_until = now() + 1 min`. Después 5 minutos, luego 15. Al acertar, el contador vuelve a 0.
4. **Respuesta uniforme**: tanto el rate limit como la cuenta bloqueada responden **429** con el mismo cuerpo (`{"error": "Demasiados intentos, intenta más tarde"}`) y la cabecera `Retry-After`. Mientras está bloqueada, la cuenta responde 429 **incluso con la contraseña correcta**. Como el límite por username también aplica a usuarios que no existen, el 429 no revela si la cuenta existe.
5. Con Gunicorn de un solo worker y varios hilos, el almacenamiento `memory://` basta. Con más workers, hace falta Redis.
6. Los límites salen de `LOGIN_RATE_LIMIT` y `GLOBAL_RATE_LIMIT` (por defecto los de arriba). Las pruebas funcionales que hacen muchos logins por minuto los relajan; la demo y las auditorías del "después" usan siempre los valores por defecto.

**Riesgo aceptado (va en el reporte)**: el bloqueo por username permite que un atacante bloquee la cuenta de otra persona a propósito (DoS de cuenta). Se mitiga con bloqueos cortos y crecientes en lugar de permanentes; la mitigación completa (CAPTCHA, MFA) queda como trabajo futuro.

✅ **Hecho cuando**:
- El script de k6 muestra respuestas 429 a partir del intento 6.
- Una prueba de pytest demuestra que la cuenta sigue bloqueada al cambiar de IP: manda los intentos con `environ_base={"REMOTE_ADDR": ...}` distintos en el cliente de prueba. Desde k6 no se puede simular, porque todo sale de tu IP y Nginx no deja falsificar `X-Forwarded-For` (Fase 3).

### Paso 2.13: Cabeceras y CORS

En la app, como respaldo; la capa principal está en Nginx (Fase 3):

- `X-Content-Type-Options: nosniff`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
- `Cache-Control: no-store`
- `Referrer-Policy: no-referrer`
- CORS: solo los orígenes de `CORS_ORIGINS`, sin `*` y sin `supports_credentials` si no lo necesitas.

✅ **Hecho cuando**: una petición con `Origin: https://evil.com` no recibe `Access-Control-Allow-Origin`.

### Paso 2.14: Logging de seguridad

Helper `log_security_event(event_type, user_id=None, **detail)`. Escribe JSON a stdout y, opcionalmente, en `security_events`.

Eventos mínimos: `login_failed`, `login_locked`, `access_denied` (403/404 por propiedad), `token_invalid`, `token_reuse`, `rate_limited` y `password_changed`.

**Nunca** registres contraseñas, tokens completos ni el body crudo del login.

✅ **Hecho cuando**: después de correr la demo de ataques, puedes contar los eventos por tipo con una consulta y ponerlos en el reporte.

### Paso 2.15: Pruebas automatizadas del backend

`hardened/tests/` con pytest y una BD de prueba:

- **Funcionales**: el registro, el login y el CRUD de libros funcionan, para demostrar que no rompiste la API.
- **Seguridad**: BOLA en libros y usuarios, mass assignment, JWT expirado, JWT con `alg: none`, reuso de refresh token, bloqueo de login, body grande y campo extra.

Cómo correrlas (BD efímera en memoria, inicializada con el mismo `01_init.sql`):

```bash
docker compose --profile test run --rm --build tests
docker compose --profile test rm -sf db-test     # al terminar
```

- Corren contra PostgreSQL real, así que prueban también RLS, triggers, funciones y permisos por columna.
- Cada prueba crea usuarios con nombres únicos y reinicia el rate limiter; no hace falta limpiar la BD.
- `filterwarnings = error` y `fail_under = 80` en `pyproject.toml`: un warning nuevo o una caída de cobertura rompen el CI.

✅ **Hecho cuando**: `pytest` pasa en verde y la cobertura de `security/` y `routes/` supera el 80 %.

---

## Fase 3: Gateway Nginx con TLS (día 4)

1. Genera el certificado con `bash nginx/gen-dev-cert.sh` (openssl, autofirmado, con SAN `localhost` y `127.0.0.1`) o con `mkcert` si lo tienes. Queda en `nginx/certs/`, ignorado por git. El mismo script sirve en el CI con `bash nginx/gen-dev-cert.sh 1`.
2. [`nginx.conf`](nginx/nginx.conf), con la imagen `nginxinc/nginx-unprivileged` (sin root, sistema de archivos de solo lectura):
   - `listen 8443 ssl;` como **único puerto publicado**. No hay redirección HTTP→HTTPS: no hay puerto HTTP que redirigir (y en Windows el 80 suele estar ocupado). Documenta en el reporte que, en producción, se publicaría el 80 solo para redirigir al 443.
   - `client_max_body_size 16k;`
   - `limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;` y una zona más estricta para `/users/v1/login`.
   - Cabeceras: `Strict-Transport-Security` (sí funciona aquí porque hay TLS), `X-Content-Type-Options`, CSP y `Referrer-Policy`. Usa `add_header ... always;` para que también salgan en respuestas 4xx y 5xx.
   - **HSTS con `max-age=300` y sin `includeSubDomains` en local**: el navegador aplica HSTS a todo `localhost`, en cualquier puerto, y rompería tus otros proyectos locales en HTTP. En el reporte, indica el valor de producción (`max-age=31536000; includeSubDomains`).
   - `server_tokens off;`
   - `proxy_set_header X-Forwarded-For $remote_addr;`: Nginx **sobrescribe** la cabecera en lugar de añadir a la que mande el cliente, y la app usa `ProxyFix(x_for=1)`. Así nadie falsifica su IP desde fuera.
   - Páginas de error propias en JSON para 400, 404, 405, 413, 429 y 5xx (`error_page`), para que Nginx no devuelva su HTML por defecto. Ojo: un `add_header` dentro de una `location` anula todas las cabeceras heredadas del `server`, así que esas `location` no llevan ninguno.
   - TLS 1.2 y 1.3 con el perfil "intermediate" de Mozilla; TLS 1.0/1.1 y los cifrados CBC se rechazan. HTTP plano al 8443 recibe un 301 a HTTPS (código 497).
   - Oculta las cabeceras de seguridad que manda la app (`proxy_hide_header`) para no duplicarlas, y pasa su `$request_id` en `X-Request-ID`: el mismo id aparece en el log de Nginx, en el de la app y en la respuesta.
3. Solo Nginx publica un puerto, y solo en `127.0.0.1:8443`. La API y la BD quedan en la red interna `backend`.

✅ **Hecho cuando**: `curl -kI https://localhost:8443/health` muestra todas las cabeceras y no aparece la versión de Nginx.

---

## Fase 4: Auditorías y métricas (días 2 y 5)

Todo se corre con un script reproducible, en contenedores unidos a la red Docker de cada versión (solo cambia la URL base):

```bash
bash audits/run.sh before        # VAmPI       -> audits/before/
bash audits/run.sh after         # endurecida  -> audits/after/
python audits/summarize.py --write   # -> docs/metricas.md
```

- Herramientas: `newman k6 semgrep zap nuclei` (se pueden pasar solo algunas: `bash audits/run.sh after newman k6`).
- Mismas imágenes en las dos fases, registradas por digest en `audits/<fase>/VERSIONS.md`. Las plantillas de Nuclei se descargan una vez en un volumen y la fase `after` reutiliza exactamente las mismas.
- En la fase `after`, el script espera 61 s entre herramientas que hacen login, para que el límite de 5/min de una no contamine a la siguiente.
- La colección de Newman ([`tests/postman/`](tests/postman/)) tiene 7 pruebas `[FUNC]` (deben pasar en ambas) y 14 `[SEC]` que afirman el resultado seguro. Para correrla desde el host con `npx newman`, sobrescribe la URL: `--env-var base_url=http://localhost:5000` o `https://localhost:8443 --insecure`.
- Hallazgos en [`docs/hallazgos.md`](docs/hallazgos.md); métricas en [`docs/metricas.md`](docs/metricas.md).

### 4.1 El "antes" (VAmPI, puerto 5000)

Guarda todo en `audits/before/` con fecha y versión de cada herramienta:

1. **ZAP**: `zap-api-scan.py -t openapi.yml -f openapi -O <url de la fase> -r zap.html -J zap.json -w zap.md -I`
   - `-O` sobrescribe el `servers` de la especificación. ZAP corre unido a la red Docker de cada versión (`http://vampi-vulnerable:5000` o `https://nginx:8443`).
   - **Sin autenticación en ambas fases** (mismos parámetros). El escaneo autenticado (con `-z "-config replacer..."`) queda como trabajo futuro: el JWT de VAmPI dura 60 s, menos que un escaneo activo.
2. **Nuclei**: `nuclei -u <url> -tags exposure,misconfig,token,jwt,cors,sqli,debug,tech -jsonl -o nuclei.jsonl`, con las plantillas de un volumen compartido por las dos fases.
3. **Semgrep**: `semgrep --config p/python --config p/flask --json` sobre `audits/before/vampi-src/` (el clon del paso 0.3).
4. **k6**: 20 intentos de login fallidos, desde la misma IP y rotando `X-Forwarded-For`; cuenta cuántos evalúa la API antes del primer 429.
5. **Newman**: la colección de seguridad con el environment `vuln`.
6. Tabla de hallazgos en `docs/hallazgos.md`, mapeada al OWASP API Top 10 (2023) con su severidad. El SQLi se mapea a API8:2023 con una nota, porque en 2023 la inyección dejó de ser una categoría propia.

### 4.2 El "después" (endurecida, puerto 8443)

Las **mismas herramientas, versiones y parámetros**, con resultados en `audits/after/`.

### 4.3 Métricas para el reporte

| Métrica | Fuente | Peso |
|---|---|---|
| Pruebas de seguridad de Newman que pasan / total | Newman | **Principal** |
| BOLA exitosos antes vs. bloqueados después | Newman | **Principal** |
| Intentos de login aceptados antes del bloqueo | k6 | Alto |
| Hallazgos por severidad | ZAP, Nuclei, Semgrep | Complementario |
| Cabeceras de seguridad presentes / esperadas | curl o ZAP | Complementario |
| Respuestas que filtran trazas o versiones | ZAP + Newman | Complementario |
| Pruebas funcionales que pasan en ambas versiones | Newman + pytest | Control de regresión |

Recuerda que los escáneres casi no detectan BOLA. Por eso Newman es la métrica principal.

---

## Fase 5: CI con GitHub Actions (día 5)

[`.github/workflows/security.yml`](.github/workflows/security.yml), que corre en cada push y pull request (y a mano con `workflow_dispatch`):

1. **Semgrep** sobre `hardened/` (sin las pruebas), con los mismos rulesets que la auditoría; falla con hallazgos de severidad ERROR.
2. **pytest** con `docker compose --profile test run --rm --build tests`; falla si una prueba falla o la cobertura baja del 80 %.
3. **e2e** (después de los dos anteriores):
   - Prepara el runner sin secretos en el repo: `python scripts/gen-env.py` (`.env` con secretos aleatorios) y `bash nginx/gen-dev-cert.sh 1` (certificado de 1 día).
   - Levanta el stack con `docker compose up -d --build --wait` y corre el seed.
   - Comprueba TLS y cabeceras con curl.
   - Corre `bash audits/run.sh after newman k6 semgrep zap`, la misma auditoría que la Fase 4.2.
   - `python3 audits/check.py after` falla si alguna prueba de Newman no pasa, si k6 no ve un 429 antes del 6º intento, si Semgrep da un ERROR o si ZAP da una alerta alta.
   - Publica las métricas en el resumen del job y sube `audits/after/` como artifact. Si algo falla, muestra los logs del stack.
4. **DevSecOps** (agregado después, tomado del proyecto hindama): `pip-audit` sobre las dependencias, gitleaks sobre todo el historial y Trivy sobre la imagen y el Dockerfile; además `pre-commit` con gitleaks antes de cada commit. Ver `docs/cumplimiento.md`, sección 6.
5. Las actions van fijadas por **commit SHA**, no por tag (un tag se puede mover; Semgrep se lo marca a VAmPI). Permisos mínimos: `contents: read`.

Antes de subirlo se validó con `actionlint` y se simularon todos sus pasos en una copia limpia del repo (sin `.env`, certificados ni el clon de VAmPI).

✅ **Hecho cuando**: el badge del workflow está en verde en el README.

---

## Fase 6: Demo, reporte y entrega (día 6)

1. **Script de demo** ([`tests/demo.py`](tests/demo.py), solo biblioteca estándar; usa `127.0.0.1` porque en Windows `localhost` prueba antes IPv6 y cada petición tarda ~2 s): corre BOLA, mass assignment, fuerza bruta y exceso de peticiones contra el puerto 5000 y luego contra el 8443, y muestra los códigos de respuesta lado a lado.
2. **Reporte** en `docs/`: metodología, inventario, hallazgos del antes, controles implementados (con su paso de este plan), métricas comparadas, limitaciones y trabajo futuro (API5 completo, API6, API7 SSRF y rotación de secretos).
3. **README**: diagrama, requisitos, levantar el proyecto en 3 comandos y la tabla de controles contra OWASP.

Entregado: [`docs/reporte.md`](docs/reporte.md) y el [README](README.md). La demo da 0/8 ataques resistidos en VAmPI y 8/8 en la versión endurecida.

---

## Calendario resumido

| Día | Fases | Entregable del día |
|---|---|---|
| 1 | 0 y 1 | Repo, VAmPI corriendo, inventario, BD con esquema, roles y seed |
| 2 | 4.1 + pasos 2.1 a 2.4 | Auditoría del "antes" guardada, app con registro seguro |
| 3 | Pasos 2.5 a 2.9 | Autenticación, JWT, rotación y autorización por objeto |
| 4 | Pasos 2.10 a 2.14 + Fase 3 | Validación, errores, rate limiting, logging, Nginx con TLS |
| 5 | 2.15, 4.2, 4.3 y Fase 5 | Pruebas, auditoría del "después", métricas y CI en verde |
| 6 | Fase 6 | Demo, reporte y README |

**Si te atrasas**, recorta en este orden: la tabla `security_events` (deja solo stdout), la rotación de refresh tokens (plan B del paso 2.6) y Nuclei. **Nunca recortes** las auditorías del "antes", las pruebas de BOLA ni el reporte.

## Checklist de controles

- [x] API1: verificación de propiedad en usuarios (403) y libros (404 uniforme, sin distinguir "no existe" de "no es tuyo")
- [x] API2: argon2id, JWT de 15 minutos, `alg` fijo, refresh rotatorio con detección de reuso
- [x] API3: `extra="forbid"` en la entrada, esquemas de salida sin campos sensibles, `_debug` eliminado
- [x] API4: rate limiting en Nginx y en la app, bloqueo progresivo, límite de body y paginación
- [x] API8: cabeceras, CORS con lista blanca, errores genéricos, TLS, sin versiones expuestas
- [x] API9: inventario documentado, endpoints de debug y `/createdb` eliminados
- [x] BD: usuario de la app con privilegios mínimos, RLS en `books`, `CHECK`s, bitácora de solo inserción y consultas parametrizadas
- [x] Secretos solo en `.env`, con `.env.example` en el repo
- [x] Logging de eventos de seguridad sin datos sensibles
