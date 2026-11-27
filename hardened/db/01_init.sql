-- =============================================================================
--  kotaro · Script de inicialización de la base de datos (PostgreSQL 16)
-- =============================================================================
--  Qué crea:
--    1. Roles con mínimos privilegios (dueño, app, auditor)
--    2. Esquemas `kotaro` (datos) y `extensions` (citext)
--    3. Tipos, tablas, restricciones e índices
--    4. Triggers de integridad y auditoría
--    5. Funciones atómicas, sin condiciones de carrera
--       (rotación de refresh tokens, contador de fallos de login)
--    6. Row-Level Security en `books` (defensa en profundidad contra BOLA)
--    7. Permisos explícitos por tabla y columna
--
--  Cómo se ejecuta:
--    - Con un SUPERUSUARIO (el POSTGRES_USER de la imagen de Docker), sobre una
--      BD vacía. En Docker se monta en /docker-entrypoint-initdb.d/ y corre
--      sola la primera vez que se crea el volumen.
--    - Lee las contraseñas de variables de entorno (\getenv, psql >= 15):
--        OWNER_DB_PASSWORD   contraseña de kotaro_owner (migraciones y seed)
--        APP_DB_PASSWORD     contraseña de kotaro_app   (la API)
--    - Manual:  OWNER_DB_PASSWORD=... APP_DB_PASSWORD=... \
--               psql -U postgres -d kotaro -f 01_init.sql
--    - Para recrear desde cero:  docker compose down -v && docker compose up
--
--  Contrato con el backend:
--    - La API se conecta como kotaro_app, en READ COMMITTED (el default).
--    - En cada transacción que toque `books`, la API debe ejecutar:
--          SELECT set_config('app.user_id', '<uuid del usuario>', true);
--      Si no lo hace, RLS no devuelve ninguna fila (falla cerrado).
--    - Los hashes de refresh token se calculan en la API (SHA-256 en hex);
--      el token en claro nunca llega a la BD.
-- =============================================================================

\set ON_ERROR_STOP on
\set QUIET on

-- -----------------------------------------------------------------------------
-- 0. Validar que llegaron las contraseñas
-- -----------------------------------------------------------------------------
\getenv owner_password OWNER_DB_PASSWORD
\getenv app_password   APP_DB_PASSWORD

\if :{?owner_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta la variable de entorno OWNER_DB_PASSWORD'; END $$;
\endif
\if :{?app_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta la variable de entorno APP_DB_PASSWORD'; END $$;
\endif

SELECT length(:'owner_password') >= 16 AND length(:'app_password') >= 16 AS pw_ok \gset
\if :pw_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'Las contraseñas deben tener al menos 16 caracteres'; END $$;
\endif

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. Roles
-- -----------------------------------------------------------------------------
--  kotaro_owner   dueño de esquema y tablas; lo usan las migraciones y el seed.
--  kotaro_app     la API; solo DML sobre columnas concretas. Sin DDL.
--  kotaro_auditor grupo sin login; solo lee la bitácora de seguridad.
-- -----------------------------------------------------------------------------
SET password_encryption = 'scram-sha-256';

SELECT format('CREATE ROLE kotaro_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'owner_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kotaro_owner') \gexec

SELECT format('CREATE ROLE kotaro_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 30 PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kotaro_app') \gexec

SELECT 'CREATE ROLE kotaro_auditor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kotaro_auditor') \gexec

-- Si los roles ya existían, sincroniza contraseñas con el .env actual
SELECT format('ALTER ROLE kotaro_owner PASSWORD %L', :'owner_password') \gexec
SELECT format('ALTER ROLE kotaro_app PASSWORD %L',   :'app_password')   \gexec

-- Límites de sesión para la API: cortan consultas lentas, bloqueos largos
-- y transacciones olvidadas (mitigan DoS y deadlocks).
-- "IN DATABASE": los roles son globales al clúster; así los ajustes solo
-- aplican en esta BD y no en otras del mismo servidor.
SELECT format('ALTER ROLE kotaro_app IN DATABASE %I SET %s', current_database(), s)
  FROM unnest(ARRAY[
         'search_path = kotaro, extensions',
         'statement_timeout = ''5s''',
         'lock_timeout = ''2s''',
         'idle_in_transaction_session_timeout = ''15s''']) AS s \gexec
SELECT format('ALTER ROLE kotaro_owner IN DATABASE %I SET search_path = kotaro, extensions',
              current_database()) \gexec

-- -----------------------------------------------------------------------------
-- 2. Base de datos y esquemas
-- -----------------------------------------------------------------------------
-- Nadie se conecta salvo los roles del proyecto.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO kotaro_owner, kotaro_app, kotaro_auditor', current_database()) \gexec

-- El esquema public no se usa: nadie puede crear objetos en él.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- citext va en su propio esquema; así revocar EXECUTE en `kotaro`
-- no rompe las funciones de comparación de citext.
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA extensions;
REVOKE ALL ON SCHEMA extensions FROM PUBLIC;
GRANT USAGE ON SCHEMA extensions TO kotaro_owner, kotaro_app, kotaro_auditor;

CREATE SCHEMA IF NOT EXISTS kotaro AUTHORIZATION kotaro_owner;
REVOKE ALL ON SCHEMA kotaro FROM PUBLIC;

-- Desde aquí todo lo crea (y es dueño) kotaro_owner
SET ROLE kotaro_owner;
SET search_path = kotaro, extensions;

-- Nada nuevo que cree kotaro_owner será ejecutable por PUBLIC por defecto.
-- Va SIN "IN SCHEMA": el EXECUTE a PUBLIC es un privilegio por defecto
-- global, y los default privileges por esquema solo pueden añadir permisos,
-- no quitar los globales (con IN SCHEMA esta línea no tendría efecto).
ALTER DEFAULT PRIVILEGES FOR ROLE kotaro_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- -----------------------------------------------------------------------------
-- 3. Tipos
-- -----------------------------------------------------------------------------
CREATE TYPE kotaro.user_role AS ENUM ('user', 'admin');

CREATE TYPE kotaro.security_event_type AS ENUM (
    'login_success',
    'login_failed',
    'login_locked',
    'access_denied',
    'token_invalid',
    'token_reuse',
    'tokens_revoked',
    'rate_limited',
    'password_changed',
    'role_changed',
    'user_deleted'
);

-- -----------------------------------------------------------------------------
-- 4. Tablas
-- -----------------------------------------------------------------------------

-- 4.1 Usuarios ---------------------------------------------------------------
CREATE TABLE kotaro.users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username             extensions.citext NOT NULL,
    email                extensions.citext NOT NULL,
    password_hash        TEXT NOT NULL,
    role                 kotaro.user_role NOT NULL DEFAULT 'user',
    failed_login_count   INTEGER NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    password_changed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT users_username_uk     UNIQUE (username),
    CONSTRAINT users_email_uk        UNIQUE (email),
    CONSTRAINT users_username_ck     CHECK (username ~ '^[a-zA-Z0-9_]{3,32}$'),
    CONSTRAINT users_email_ck        CHECK (length(email) <= 254
                                            AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    -- Solo se aceptan hashes argon2id: un INSERT con texto plano falla aquí
    CONSTRAINT users_password_hash_ck CHECK (password_hash LIKE '$argon2id$%'
                                             AND length(password_hash) BETWEEN 60 AND 255),
    CONSTRAINT users_failed_login_ck CHECK (failed_login_count >= 0)
);

COMMENT ON TABLE  kotaro.users IS 'Usuarios de la API. username y email son case-insensitive (citext).';
COMMENT ON COLUMN kotaro.users.password_hash IS 'Hash argon2id generado por la API. Nunca texto plano.';

-- 4.2 Libros -----------------------------------------------------------------
CREATE TABLE kotaro.books (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id    UUID NOT NULL REFERENCES kotaro.users(id) ON DELETE CASCADE,
    title       VARCHAR(200) NOT NULL,
    secret      VARCHAR(2000) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Único por dueño: dos usuarios pueden tener un libro con el mismo título.
    -- También resuelve la carrera de dos POST simultáneos del mismo usuario.
    CONSTRAINT books_owner_title_uk UNIQUE (owner_id, title),
    CONSTRAINT books_title_ck       CHECK (length(btrim(title)) > 0),
    CONSTRAINT books_secret_ck      CHECK (length(secret) > 0)
);
-- El índice único (owner_id, title) ya cubre las búsquedas por owner_id.

COMMENT ON TABLE kotaro.books IS 'Protegida con RLS: cada usuario solo ve y modifica sus libros.';

-- 4.3 Refresh tokens ---------------------------------------------------------
CREATE TABLE kotaro.refresh_tokens (
    id           UUID PRIMARY KEY,                -- = claim jti del JWT
    user_id      UUID NOT NULL REFERENCES kotaro.users(id) ON DELETE CASCADE,
    family_id    UUID NOT NULL,                   -- cadena de rotación (una por login)
    token_hash   CHAR(64) NOT NULL,               -- SHA-256 en hex
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,                     -- se marca al rotar
    revoked_at   TIMESTAMPTZ,
    replaced_by  UUID REFERENCES kotaro.refresh_tokens(id),
    ip           INET,
    user_agent   VARCHAR(256),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT rt_token_hash_ck CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT rt_expires_ck    CHECK (expires_at > created_at
                                       AND expires_at <= created_at + interval '30 days'),
    CONSTRAINT rt_replaced_ck   CHECK (replaced_by IS NULL OR used_at IS NOT NULL)
);

CREATE INDEX rt_user_idx   ON kotaro.refresh_tokens(user_id);
CREATE INDEX rt_family_idx ON kotaro.refresh_tokens(family_id);

-- Anti-carrera: como máximo UN token vivo por familia. Si dos peticiones de
-- refresh concurrentes intentaran emitir un sucesor cada una, la segunda
-- falla aquí aunque se salte la función rotate_refresh_token().
CREATE UNIQUE INDEX rt_one_active_per_family_uk
    ON kotaro.refresh_tokens(family_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

-- 4.4 Bitácora de seguridad (solo inserción) ---------------------------------
CREATE TABLE kotaro.security_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type  kotaro.security_event_type NOT NULL,
    user_id     UUID REFERENCES kotaro.users(id) ON DELETE SET NULL,
    ip          INET,
    path        VARCHAR(256),
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT se_detail_size_ck CHECK (pg_column_size(detail) <= 4096)
);

CREATE INDEX se_type_time_idx ON kotaro.security_events(event_type, created_at DESC);
CREATE INDEX se_user_idx      ON kotaro.security_events(user_id) WHERE user_id IS NOT NULL;

COMMENT ON TABLE kotaro.security_events IS 'Append-only: los triggers impiden UPDATE, DELETE y TRUNCATE (salvo el SET NULL de la FK al borrar un usuario).';

-- -----------------------------------------------------------------------------
-- 5. Funciones de trigger
-- -----------------------------------------------------------------------------
-- Todas fijan search_path para que nadie pueda secuestrarlas creando objetos
-- con el mismo nombre en otro esquema.

-- 5.1 users: inmutables, updated_at y fecha de cambio de contraseña -----------
CREATE FUNCTION kotaro.tg_users_before_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'id y created_at son inmutables'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        NEW.password_changed_at := now();
    END IF;

    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER users_before_update
    BEFORE UPDATE ON kotaro.users
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_users_before_update();

-- 5.2 users: nunca dejar el sistema sin administradores ----------------------
-- Carrera evitada: dos admins se degradan o se borran mutuamente en paralelo.
-- El advisory lock serializa esas operaciones, y en READ COMMITTED cada
-- consulta del trigger toma un snapshot nuevo, así que la segunda transacción
-- ve el cambio ya confirmado de la primera.
CREATE FUNCTION kotaro.tg_users_protect_last_admin()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    IF OLD.role = 'admin'
       AND (TG_OP = 'DELETE' OR NEW.role IS DISTINCT FROM 'admin') THEN

        PERFORM pg_advisory_xact_lock(hashtext('kotaro.users.last_admin'));

        IF NOT EXISTS (SELECT 1 FROM kotaro.users
                       WHERE role = 'admin' AND id <> OLD.id) THEN
            RAISE EXCEPTION 'No se puede eliminar o degradar al último administrador'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER users_protect_last_admin
    BEFORE UPDATE OF role OR DELETE ON kotaro.users
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_users_protect_last_admin();

-- 5.3 users: revocar sesiones al cambiar contraseña o rol --------------------
CREATE FUNCTION kotaro.tg_users_revoke_sessions()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    v_revoked INTEGER;
BEGIN
    UPDATE kotaro.refresh_tokens
       SET revoked_at = now()
     WHERE user_id = NEW.id
       AND revoked_at IS NULL;
    GET DIAGNOSTICS v_revoked = ROW_COUNT;

    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        INSERT INTO kotaro.security_events (event_type, user_id, detail)
        VALUES ('password_changed', NEW.id,
                jsonb_build_object('tokens_revoked', v_revoked));
    END IF;

    IF NEW.role IS DISTINCT FROM OLD.role THEN
        INSERT INTO kotaro.security_events (event_type, user_id, detail)
        VALUES ('role_changed', NEW.id,
                jsonb_build_object('from', OLD.role, 'to', NEW.role,
                                   'tokens_revoked', v_revoked));
    END IF;

    RETURN NULL;
END;
$$;

CREATE TRIGGER users_revoke_sessions
    AFTER UPDATE ON kotaro.users
    FOR EACH ROW
    WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash
          OR OLD.role IS DISTINCT FROM NEW.role)
    EXECUTE FUNCTION kotaro.tg_users_revoke_sessions();

-- 5.4 users: dejar rastro de los borrados -----------------------------------
CREATE FUNCTION kotaro.tg_users_log_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    -- user_id va NULL porque la fila ya no existe (la FK fallaría)
    INSERT INTO kotaro.security_events (event_type, user_id, detail)
    VALUES ('user_deleted', NULL,
            jsonb_build_object('deleted_user_id', OLD.id,
                               'username', OLD.username::text,
                               'role', OLD.role));
    RETURN NULL;
END;
$$;

CREATE TRIGGER users_log_delete
    AFTER DELETE ON kotaro.users
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_users_log_delete();

-- 5.5 books: el dueño no se puede cambiar ------------------------------------
-- Bloquea "transferir" un libro a otro usuario (mass assignment de owner_id).
CREATE FUNCTION kotaro.tg_books_before_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id
       OR NEW.owner_id <> OLD.owner_id
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'id, owner_id y created_at son inmutables'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER books_before_update
    BEFORE UPDATE ON kotaro.books
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_books_before_update();

-- 5.6 refresh_tokens: transiciones de estado de un solo sentido -------------
-- Un token usado o revocado no puede "revivir", y los datos de identidad del
-- token (hash, dueño, familia, expiración) no cambian nunca.
CREATE FUNCTION kotaro.tg_refresh_tokens_before_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id         <> OLD.id
       OR NEW.user_id    <> OLD.user_id
       OR NEW.family_id  <> OLD.family_id
       OR NEW.token_hash <> OLD.token_hash
       OR NEW.expires_at <> OLD.expires_at
       OR NEW.created_at <> OLD.created_at
       OR NEW.ip         IS DISTINCT FROM OLD.ip
       OR NEW.user_agent IS DISTINCT FROM OLD.user_agent THEN
        RAISE EXCEPTION 'Los datos de identidad del refresh token son inmutables'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at THEN
        RAISE EXCEPTION 'used_at solo puede establecerse una vez'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'Un token revocado no puede reactivarse'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF OLD.replaced_by IS NOT NULL AND NEW.replaced_by IS DISTINCT FROM OLD.replaced_by THEN
        RAISE EXCEPTION 'replaced_by solo puede establecerse una vez'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER refresh_tokens_before_update
    BEFORE UPDATE ON kotaro.refresh_tokens
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_refresh_tokens_before_update();

-- 5.7 security_events: append-only -------------------------------------------
-- Única excepción: la acción ON DELETE SET NULL de la FK user_id. Al borrar un
-- usuario, PostgreSQL ejecuta "UPDATE ... SET user_id = NULL" sobre sus
-- eventos; si se bloqueara, ningún usuario con eventos podría borrarse.
-- Se permite solo si viene anidada en otro trigger (la FK, pg_trigger_depth()
-- > 1), solo pone user_id en NULL y no toca ninguna otra columna.
CREATE FUNCTION kotaro.tg_security_events_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND pg_trigger_depth() > 1
       AND OLD.user_id IS NOT NULL
       AND NEW.user_id IS NULL
       AND (NEW.id, NEW.event_type, NEW.ip, NEW.path, NEW.detail, NEW.created_at)
           IS NOT DISTINCT FROM
           (OLD.id, OLD.event_type, OLD.ip, OLD.path, OLD.detail, OLD.created_at) THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'security_events es de solo inserción (% bloqueado)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER security_events_no_update_delete
    BEFORE UPDATE OR DELETE ON kotaro.security_events
    FOR EACH ROW EXECUTE FUNCTION kotaro.tg_security_events_immutable();

CREATE TRIGGER security_events_no_truncate
    BEFORE TRUNCATE ON kotaro.security_events
    FOR EACH STATEMENT EXECUTE FUNCTION kotaro.tg_security_events_immutable();

-- -----------------------------------------------------------------------------
-- 6. Funciones de negocio atómicas (las llama la API)
-- -----------------------------------------------------------------------------
-- Son SECURITY INVOKER (el default): corren con los permisos de quien las
-- llama, así que no abren ningún privilegio que kotaro_app no tenga ya.

-- 6.1 Identidad del usuario actual (para RLS) --------------------------------
CREATE FUNCTION kotaro.current_app_user_id()
RETURNS UUID
LANGUAGE sql
STABLE
SET search_path = kotaro, extensions, pg_temp
AS $$
    SELECT NULLIF(current_setting('app.user_id', true), '')::uuid;
$$;

-- 6.2 Fallo de login: contador y bloqueo progresivo --------------------------
-- Carrera evitada: N intentos simultáneos leen failed_login_count = 4 y todos
-- escriben 5 (actualización perdida). Aquí el incremento ocurre dentro de un
-- único UPDATE con bloqueo de fila, así que cada intento cuenta.
-- Bloqueos: 5 fallos -> 1 min, 10 -> 5 min, 15 o más -> 15 min.
CREATE FUNCTION kotaro.register_login_failure(
    p_user_id UUID,
    p_ip      INET DEFAULT NULL
)
RETURNS TIMESTAMPTZ   -- locked_until resultante (NULL si no quedó bloqueado)
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    v_count  INTEGER;
    v_locked TIMESTAMPTZ;
BEGIN
    UPDATE kotaro.users u
       SET failed_login_count = u.failed_login_count + 1,
           locked_until = CASE
               WHEN (u.failed_login_count + 1) % 5 = 0 THEN
                   now() + CASE (u.failed_login_count + 1) / 5
                               WHEN 1 THEN interval '1 minute'
                               WHEN 2 THEN interval '5 minutes'
                               ELSE        interval '15 minutes'
                           END
               ELSE u.locked_until
           END
     WHERE u.id = p_user_id
    RETURNING u.failed_login_count, u.locked_until
         INTO v_count, v_locked;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
    VALUES ('login_failed', p_user_id, p_ip,
            jsonb_build_object('failed_count', v_count));

    IF v_count % 5 = 0 THEN
        INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
        VALUES ('login_locked', p_user_id, p_ip,
                jsonb_build_object('failed_count', v_count,
                                   'locked_until', v_locked));
    END IF;

    IF v_locked IS NOT NULL AND v_locked > now() THEN
        RETURN v_locked;
    END IF;
    RETURN NULL;
END;
$$;

-- 6.3 Login exitoso: reinicia el contador -----------------------------------
CREATE FUNCTION kotaro.register_login_success(
    p_user_id UUID,
    p_ip      INET DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
BEGIN
    UPDATE kotaro.users
       SET failed_login_count = 0,
           locked_until = NULL
     WHERE id = p_user_id
       AND (failed_login_count <> 0 OR locked_until IS NOT NULL);

    INSERT INTO kotaro.security_events (event_type, user_id, ip)
    VALUES ('login_success', p_user_id, p_ip);
END;
$$;

-- 6.4 Rotación de refresh token con detección de reuso ----------------------
-- Carrera evitada: dos peticiones con el mismo refresh token llegan a la vez.
-- SELECT ... FOR UPDATE bloquea la fila: la segunda espera, luego ve
-- used_at ya establecido y lo trata como REUSO (revoca toda la familia).
-- Así nunca se emiten dos sucesores válidos para un mismo token.
--
-- Resultados posibles:
--   'ok'       token rotado; la API entrega el nuevo par
--   'invalid'  no existe, el hash no coincide o ya estaba revocado
--   'expired'  vencido
--   'reuse'    ya se había usado: se revocó toda la familia
CREATE FUNCTION kotaro.rotate_refresh_token(
    p_old_jti        UUID,
    p_old_hash       TEXT,
    p_new_jti        UUID,
    p_new_hash       TEXT,
    p_new_expires_at TIMESTAMPTZ,
    p_ip             INET DEFAULT NULL,
    p_user_agent     TEXT DEFAULT NULL
)
RETURNS TABLE (result TEXT, token_user_id UUID, token_family_id UUID)
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    r kotaro.refresh_tokens%ROWTYPE;
BEGIN
    SELECT * INTO r
      FROM kotaro.refresh_tokens t
     WHERE t.id = p_old_jti
       FOR UPDATE;

    IF NOT FOUND OR r.token_hash <> p_old_hash THEN
        INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
        VALUES ('token_invalid', r.user_id, p_ip,
                jsonb_build_object('jti', p_old_jti, 'reason', 'not_found_or_hash'));
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    IF r.revoked_at IS NOT NULL THEN
        INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
        VALUES ('token_invalid', r.user_id, p_ip,
                jsonb_build_object('jti', p_old_jti, 'reason', 'revoked'));
        RETURN QUERY SELECT 'invalid'::text, r.user_id, r.family_id;
        RETURN;
    END IF;

    IF r.used_at IS NOT NULL THEN
        -- Reuso: alguien tiene una copia del token. Se cierra toda la sesión.
        UPDATE kotaro.refresh_tokens
           SET revoked_at = now()
         WHERE family_id = r.family_id
           AND revoked_at IS NULL;

        INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
        VALUES ('token_reuse', r.user_id, p_ip,
                jsonb_build_object('jti', p_old_jti, 'family_id', r.family_id));
        RETURN QUERY SELECT 'reuse'::text, r.user_id, r.family_id;
        RETURN;
    END IF;

    IF r.expires_at <= now() THEN
        RETURN QUERY SELECT 'expired'::text, r.user_id, r.family_id;
        RETURN;
    END IF;

    -- Orden importante por el índice "un token vivo por familia":
    -- 1) marcar el viejo como usado, 2) insertar el nuevo, 3) enlazarlos.
    UPDATE kotaro.refresh_tokens SET used_at = now() WHERE id = r.id;

    INSERT INTO kotaro.refresh_tokens
           (id, user_id, family_id, token_hash, expires_at, ip, user_agent)
    VALUES (p_new_jti, r.user_id, r.family_id, p_new_hash, p_new_expires_at,
            p_ip, left(p_user_agent, 256));

    UPDATE kotaro.refresh_tokens SET replaced_by = p_new_jti WHERE id = r.id;

    RETURN QUERY SELECT 'ok'::text, r.user_id, r.family_id;
END;
$$;

-- 6.5 Revocaciones explícitas (logout / logout de todos los dispositivos) ----
CREATE FUNCTION kotaro.revoke_token_family(p_family_id UUID)
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    v_count INTEGER;
    v_user  UUID;
BEGIN
    SELECT user_id INTO v_user
      FROM kotaro.refresh_tokens
     WHERE family_id = p_family_id
     LIMIT 1;

    UPDATE kotaro.refresh_tokens
       SET revoked_at = now()
     WHERE family_id = p_family_id
       AND revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;

    IF v_count > 0 THEN
        INSERT INTO kotaro.security_events (event_type, user_id, detail)
        VALUES ('tokens_revoked', v_user,
                jsonb_build_object('family_id', p_family_id, 'count', v_count));
    END IF;
    RETURN v_count;
END;
$$;

CREATE FUNCTION kotaro.revoke_user_tokens(p_user_id UUID)
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    v_count INTEGER;
BEGIN
    UPDATE kotaro.refresh_tokens
       SET revoked_at = now()
     WHERE user_id = p_user_id
       AND revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;

    IF v_count > 0 THEN
        INSERT INTO kotaro.security_events (event_type, user_id, detail)
        VALUES ('tokens_revoked', p_user_id,
                jsonb_build_object('scope', 'all', 'count', v_count));
    END IF;
    RETURN v_count;
END;
$$;

-- 6.6 Mantenimiento: purgar tokens vencidos (solo kotaro_owner, vía cron) ----
CREATE FUNCTION kotaro.purge_expired_refresh_tokens(p_older_than INTERVAL DEFAULT interval '7 days')
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = kotaro, extensions, pg_temp
AS $$
DECLARE
    v_count INTEGER;
BEGIN
    -- Se borran tokens vencidos hace tiempo. Se conservan los que todavía son
    -- apuntados (replaced_by) por un token que no se purga, para no romper la FK.
    DELETE FROM kotaro.refresh_tokens
     WHERE expires_at < now() - p_older_than
       AND id NOT IN (SELECT replaced_by FROM kotaro.refresh_tokens
                       WHERE replaced_by IS NOT NULL
                         AND expires_at >= now() - p_older_than);
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;

-- -----------------------------------------------------------------------------
-- 7. Row-Level Security en books (defensa en profundidad contra BOLA)
-- -----------------------------------------------------------------------------
-- Aunque la API olvide el filtro "WHERE owner_id = ...", la BD solo devuelve
-- y deja modificar los libros del usuario fijado en app.user_id.
-- kotaro_owner es dueño de la tabla y no está sujeto a RLS (sin FORCE), por
-- eso el seed puede insertar libros de cualquier usuario.
ALTER TABLE kotaro.books ENABLE ROW LEVEL SECURITY;

CREATE POLICY books_owner_only ON kotaro.books
    FOR ALL
    TO kotaro_app
    USING      (owner_id = kotaro.current_app_user_id())
    WITH CHECK (owner_id = kotaro.current_app_user_id());

-- -----------------------------------------------------------------------------
-- 8. Permisos
-- -----------------------------------------------------------------------------
-- Explícitos tabla por tabla y columna por columna. No se usan default
-- privileges para DML: una tabla nueva no queda expuesta a la API hasta que
-- alguien la otorgue a propósito.

REVOKE ALL ON ALL TABLES    IN SCHEMA kotaro FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA kotaro FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA kotaro FROM PUBLIC;

GRANT USAGE ON SCHEMA kotaro TO kotaro_app, kotaro_auditor;

-- users ------------------------------------------------------------------
-- La API NO puede escribir `role`: ni al registrar (mass assignment) ni
-- después (escalada). Los admins solo se crean con kotaro_owner (seed).
GRANT SELECT, DELETE ON kotaro.users TO kotaro_app;
GRANT INSERT (username, email, password_hash) ON kotaro.users TO kotaro_app;
GRANT UPDATE (email, password_hash, failed_login_count, locked_until)
    ON kotaro.users TO kotaro_app;

-- books ------------------------------------------------------------------
GRANT SELECT, DELETE ON kotaro.books TO kotaro_app;
GRANT INSERT (owner_id, title, secret) ON kotaro.books TO kotaro_app;
GRANT UPDATE (title, secret) ON kotaro.books TO kotaro_app;

-- refresh_tokens ---------------------------------------------------------
-- Sin DELETE: la purga es tarea de mantenimiento del owner.
GRANT SELECT ON kotaro.refresh_tokens TO kotaro_app;
GRANT INSERT (id, user_id, family_id, token_hash, expires_at, ip, user_agent)
    ON kotaro.refresh_tokens TO kotaro_app;
GRANT UPDATE (used_at, revoked_at, replaced_by) ON kotaro.refresh_tokens TO kotaro_app;

-- security_events ----------------------------------------------------------
-- La API solo escribe; no puede leer, editar ni borrar la bitácora.
GRANT INSERT (event_type, user_id, ip, path, detail)
    ON kotaro.security_events TO kotaro_app;
GRANT SELECT ON kotaro.security_events TO kotaro_auditor;

-- funciones ----------------------------------------------------------------
GRANT EXECUTE ON FUNCTION
    kotaro.current_app_user_id(),
    kotaro.register_login_failure(UUID, INET),
    kotaro.register_login_success(UUID, INET),
    kotaro.rotate_refresh_token(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, INET, TEXT),
    kotaro.revoke_token_family(UUID),
    kotaro.revoke_user_tokens(UUID)
TO kotaro_app;
-- purge_expired_refresh_tokens queda solo para kotaro_owner.

RESET ROLE;
COMMIT;

\echo '✔ Base de datos kotaro inicializada: roles, esquema, triggers, RLS y permisos.'
