-- =============================================================================
--  kotaro · Rol de respaldo (ISO 27002 8.13; segregación de funciones 5.3)
-- =============================================================================
--  kotaro_backup solo LEE: lo usa pg_dump para los respaldos. No es el dueño
--  del esquema (kotaro_owner) ni la API (kotaro_app): si se filtra su
--  contraseña, no sirve para modificar ni borrar nada.
--
--  - BYPASSRLS: sin él, pg_dump no puede volcar `books` (RLS solo deja ver
--    los libros de app.user_id). Solo un superusuario puede concederlo, por
--    eso vive aquí y no en una migración.
--  - default_transaction_read_only y CONNECTION LIMIT 2.
--  - Privilegios por defecto: las tablas que creen las migraciones futuras
--    (como kotaro_owner) también se respaldan sin tocar este script.
--
--  Cómo se ejecuta (como superusuario, sobre la BD de la app):
--    - En Docker corre solo, después de 01_init.sql, al crear el volumen.
--    - En una BD existente: bash scripts/backup-role.sh
--  Lee BACKUP_DB_PASSWORD del entorno (\getenv, psql >= 15).
-- =============================================================================

\set ON_ERROR_STOP on
\set QUIET on

\getenv backup_password BACKUP_DB_PASSWORD
\if :{?backup_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta la variable de entorno BACKUP_DB_PASSWORD'; END $$;
\endif
SELECT length(:'backup_password') >= 16 AS pw_ok \gset
\if :pw_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'BACKUP_DB_PASSWORD debe tener al menos 16 caracteres'; END $$;
\endif

BEGIN;

SET password_encryption = 'scram-sha-256';
SELECT format('CREATE ROLE kotaro_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION '
              'BYPASSRLS NOINHERIT CONNECTION LIMIT 2 PASSWORD %L', :'backup_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kotaro_backup') \gexec
SELECT format('ALTER ROLE kotaro_backup PASSWORD %L', :'backup_password') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO kotaro_backup', current_database()) \gexec
SELECT format('ALTER ROLE kotaro_backup IN DATABASE %I SET default_transaction_read_only = on',
              current_database()) \gexec

GRANT USAGE ON SCHEMA kotaro, extensions TO kotaro_backup;
GRANT SELECT ON ALL TABLES IN SCHEMA kotaro TO kotaro_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA kotaro TO kotaro_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE kotaro_owner IN SCHEMA kotaro GRANT SELECT ON TABLES TO kotaro_backup;
ALTER DEFAULT PRIVILEGES FOR ROLE kotaro_owner IN SCHEMA kotaro GRANT SELECT ON SEQUENCES TO kotaro_backup;

COMMIT;

\echo '✔ Rol kotaro_backup listo (solo lectura, BYPASSRLS para pg_dump).'
