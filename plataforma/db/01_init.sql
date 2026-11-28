-- =============================================================================
--  kotaro · Plataforma de auditoría · Inicialización de la BD (PostgreSQL 16)
-- =============================================================================
--  Base de datos propia, en su propia instancia (servicio platform-db,
--  ADR-015): no comparte servidor con el laboratorio, que es un blanco.
--
--  Qué crea (las tablas llegan con las migraciones, desde la fase 1):
--    1. Roles con mínimos privilegios
--         platform_owner   dueño del esquema; migraciones
--         platform_app     la API; solo DML que se otorgue tabla por tabla
--         platform_worker  el motor; solo lo que necesite cada ejecución
--    2. Esquemas `platform` (datos) y `extensions` (citext)
--    3. Privilegios por defecto cerrados: nada nuevo queda expuesto
--
--  Cómo se ejecuta: con el superusuario de la imagen, al crear el volumen
--  (docker-entrypoint-initdb.d). Lee las contraseñas del entorno:
--    PLATFORM_OWNER_DB_PASSWORD, PLATFORM_APP_DB_PASSWORD, PLATFORM_WORKER_DB_PASSWORD
-- =============================================================================

\set ON_ERROR_STOP on
\set QUIET on

\getenv owner_password  PLATFORM_OWNER_DB_PASSWORD
\getenv app_password    PLATFORM_APP_DB_PASSWORD
\getenv worker_password PLATFORM_WORKER_DB_PASSWORD
\if :{?owner_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta PLATFORM_OWNER_DB_PASSWORD'; END $$;
\endif
\if :{?app_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta PLATFORM_APP_DB_PASSWORD'; END $$;
\endif
\if :{?worker_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta PLATFORM_WORKER_DB_PASSWORD'; END $$;
\endif
SELECT length(:'owner_password') >= 16 AND length(:'app_password') >= 16
       AND length(:'worker_password') >= 16 AS pw_ok \gset
\if :pw_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'Las contraseñas deben tener al menos 16 caracteres'; END $$;
\endif

BEGIN;

-- 1. Roles --------------------------------------------------------------------
SET password_encryption = 'scram-sha-256';

SELECT format('CREATE ROLE platform_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'owner_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform_owner') \gexec
SELECT format('CREATE ROLE platform_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 30 PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform_app') \gexec
SELECT format('CREATE ROLE platform_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 20 PASSWORD %L', :'worker_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform_worker') \gexec

SELECT format('ALTER ROLE platform_owner PASSWORD %L', :'owner_password') \gexec
SELECT format('ALTER ROLE platform_app PASSWORD %L', :'app_password') \gexec
SELECT format('ALTER ROLE platform_worker PASSWORD %L', :'worker_password') \gexec

-- Límites de sesión: la API responde rápido; el worker tolera consultas algo
-- más largas, pero nunca transacciones olvidadas.
SELECT format('ALTER ROLE platform_app IN DATABASE %I SET %s', current_database(), s)
  FROM unnest(ARRAY[
         'search_path = platform, extensions',
         'statement_timeout = ''5s''',
         'lock_timeout = ''2s''',
         'idle_in_transaction_session_timeout = ''15s''']) AS s \gexec
SELECT format('ALTER ROLE platform_worker IN DATABASE %I SET %s', current_database(), s)
  FROM unnest(ARRAY[
         'search_path = platform, extensions',
         'statement_timeout = ''15s''',
         'lock_timeout = ''5s''',
         'idle_in_transaction_session_timeout = ''60s''']) AS s \gexec
SELECT format('ALTER ROLE platform_owner IN DATABASE %I SET search_path = platform, extensions',
              current_database()) \gexec

-- 2. Base de datos y esquemas -------------------------------------------------
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()) \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO platform_owner, platform_app, platform_worker',
              current_database()) \gexec

REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS extensions;
CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA extensions;
REVOKE ALL ON SCHEMA extensions FROM PUBLIC;
GRANT USAGE ON SCHEMA extensions TO platform_owner, platform_app, platform_worker;

CREATE SCHEMA IF NOT EXISTS platform AUTHORIZATION platform_owner;
REVOKE ALL ON SCHEMA platform FROM PUBLIC;
GRANT USAGE ON SCHEMA platform TO platform_app, platform_worker;

-- 3. Privilegios por defecto ----------------------------------------------------
-- Nada que cree platform_owner será ejecutable por PUBLIC. Las tablas no
-- tienen privilegios por defecto para la API ni el worker: cada migración
-- otorga lo justo, tabla por tabla y columna por columna.
SET ROLE platform_owner;
ALTER DEFAULT PRIVILEGES FOR ROLE platform_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
RESET ROLE;

COMMIT;

\echo '✔ BD de la plataforma inicializada: roles, esquemas y privilegios por defecto.'
