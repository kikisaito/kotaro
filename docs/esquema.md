# Esquema de la base de datos (versión endurecida)

La fuente de verdad es [`hardened/db/01_init.sql`](../hardened/db/01_init.sql). Este documento resume el diseño y lo contrasta con el [inventario de VAmPI](inventario.md).

## Diagrama entidad-relación

```mermaid
erDiagram
    users ||--o{ books : "es dueño de"
    users ||--o{ refresh_tokens : "tiene sesiones"
    users |o--o{ security_events : "aparece en (user_id puede ser NULL)"
    refresh_tokens |o--o| refresh_tokens : "replaced_by (cadena de rotación)"

    users {
        uuid id PK
        citext username UK "^[a-zA-Z0-9_]{3,32}$"
        citext email UK "<= 254"
        text password_hash "solo $argon2id$"
        user_role role "user | admin, la API no puede escribirla"
        int failed_login_count
        timestamptz locked_until
        timestamptz password_changed_at
        timestamptz created_at
        timestamptz updated_at
    }
    books {
        uuid id PK
        uuid owner_id FK "inmutable, RLS"
        varchar_200 title "único por dueño"
        varchar_2000 secret
        timestamptz created_at
        timestamptz updated_at
    }
    refresh_tokens {
        uuid id PK "= jti del JWT"
        uuid user_id FK
        uuid family_id "un solo token vivo por familia"
        char_64 token_hash "SHA-256 hex"
        timestamptz expires_at "<= 30 días"
        timestamptz used_at "se marca al rotar"
        timestamptz revoked_at
        uuid replaced_by FK
        inet ip
        varchar_256 user_agent
        timestamptz created_at
    }
    security_events {
        bigint id PK
        security_event_type event_type
        uuid user_id FK "SET NULL al borrar el usuario"
        inet ip
        varchar_256 path
        jsonb detail "<= 4 KB"
        timestamptz created_at
    }
```

Todo vive en el esquema `kotaro`. `citext` va en un esquema aparte, `extensions`, y el esquema `public` queda cerrado para todos.

## Roles

| Rol | Login | Para qué | Puede |
|---|---|---|---|
| `POSTGRES_USER` (`postgres_admin`) | Sí | Arranque de la imagen de Docker | Superusuario. Solo corre `01_init.sql` la primera vez; ni la API ni las migraciones lo usan |
| `kotaro_owner` | Sí | Migraciones y seed | Dueño del esquema y las tablas. **No** es superusuario |
| `kotaro_app` | Sí | La API | Solo DML, columna por columna. Sin DDL, sin escribir `role`, sin leer la bitácora |
| `kotaro_auditor` | No (grupo) | Reportes | Solo `SELECT` sobre `security_events` |

`kotaro_app` tiene además límites de sesión en esta BD: `statement_timeout = 5s`, `lock_timeout = 2s` e `idle_in_transaction_session_timeout = 15s`.

## Decisiones de diseño (para el reporte)

| Decisión | Qué cierra | Dónde |
|---|---|---|
| UUID en lugar de IDs secuenciales | Dificulta adivinar recursos. No sustituye la verificación de propiedad, solo la complementa | Todas las PK salvo la bitácora |
| `owner_id` obligatorio e inmutable en `books` | API1 (BOLA): toda consulta filtra por dueño y un libro no se puede "transferir" | FK + trigger `tg_books_before_update` |
| **Row-Level Security** en `books` | API1, defensa en profundidad: aunque la API olvide el `WHERE owner_id`, la BD solo devuelve los libros del usuario de `app.user_id`. Si la API no fija la variable, no ve ninguna fila (falla cerrado) | Política `books_owner_only` |
| `kotaro_app` sin permiso sobre `users.role` | API3 (mass assignment) y escalada: la API no puede crear ni promover administradores aunque tenga un bug | `GRANT INSERT/UPDATE` por columna |
| `CHECK` y longitudes máximas | Si la validación de la app falla, la BD sigue rechazando datos inválidos. Un hash que no sea argon2id (por ejemplo, texto plano) no entra | Restricciones `*_ck` |
| `username` y `email` con `citext` | Evita duplicados como `Alice` y `alice`, que permitirían suplantar | Columnas `citext` + `UNIQUE` |
| Refresh tokens con hash, `family_id` y "un token vivo por familia" | API2: rotación, revocación y detección de reuso. Si se usa un token ya rotado, se cortan todas las sesiones de la cuenta, también los access tokens (`sessions_valid_after`, migración 0005) | Función `rotate_refresh_token` + índice único parcial |
| Funciones atómicas para el login | Condiciones de carrera: N intentos simultáneos no pierden incrementos del contador de fallos | `register_login_failure` / `register_login_success` |
| Bloqueo progresivo | API4 / fuerza bruta: 5 fallos → 1 min, 10 → 5 min, 15 o más → 15 min | `register_login_failure` |
| Cambiar contraseña o rol revoca las sesiones | API2: una sesión robada no sobrevive al cambio de contraseña | Trigger `tg_users_revoke_sessions` |
| Nunca queda el sistema sin administradores | Disponibilidad: dos admins no se pueden degradar mutuamente en paralelo | Trigger `tg_users_protect_last_admin` + advisory lock |
| Bitácora de solo inserción | Evidencia: ni el owner puede editar, borrar o truncar eventos. Excepciones: el `SET NULL` de la FK al borrar un usuario y la purga por retención (solo eventos de más de 180 días, registrada) | Triggers sobre `security_events`, `purge_security_events` (migración 0004, [ADR-011](adr/011-retencion-de-la-bitacora.md)) |
| Privilegios mínimos y explícitos | Una inyección no puede ejecutar `DROP TABLE` ni crear funciones. Una tabla nueva no queda expuesta a la API hasta que se otorgue a propósito | Sección 8 de `01_init.sql` |

## Contraste con el inventario

| Riesgo de VAmPI | Respuesta de la BD |
|---|---|
| `_debug` expone contraseñas en texto plano | Solo hay hashes argon2id (`CHECK`), y `kotaro_app` no tiene forma de guardar otra cosa |
| Registro con `"admin": true` | `kotaro_app` no tiene `INSERT` sobre `role`: el valor por defecto `'user'` es el único posible |
| BOLA en `GET /books/v1/{book_title}` | RLS por `owner_id`; un libro ajeno es indistinguible de uno inexistente |
| BOLA en `PUT /users/v1/{username}/password` | La BD no puede saber quién llama a `users`: esta verificación es de la API (paso 2.8). Cambiar la contraseña sí revoca las sesiones |
| SQLi en `GET /users/v1/{username}` | Consultas parametrizadas en la API (paso 2.2); si aun así hubiera inyección, `kotaro_app` no tiene DDL y `statement_timeout` corta consultas lentas |
| `/createdb` reinicia la BD | No existe: el seed es un script que corre `kotaro_owner` (`hardened/app/seed.py`) |
| Fuerza bruta en el login | Contador atómico y bloqueo progresivo en la BD, además del rate limiting de la API y Nginx |

## Contrato con el backend

- La API se conecta como `kotaro_app`, en `READ COMMITTED` (el valor por defecto).
- En cada transacción que toque `books`, ejecuta primero `SELECT set_config('app.user_id', '<uuid>', true)`. El tercer argumento `true` hace que la variable dure solo esa transacción, así que no se "filtra" a otra petición que reutilice la conexión del pool.
- El hash del refresh token (SHA-256 en hex) se calcula en la API; el token en claro nunca llega a la BD.
- Para el login usa `register_login_failure()` y `register_login_success()`, y para el refresh, `rotate_refresh_token()`, en lugar de escribir esas columnas a mano.
