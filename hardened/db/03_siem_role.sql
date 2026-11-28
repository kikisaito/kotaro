-- =============================================================================
--  kotaro · Rol del SIEM (ISO 27002 8.15, 8.16; segregación de funciones 5.3)
-- =============================================================================
--  kotaro_siem lo usa el shipper (hardened/app/siem_shipper.py) para copiar
--  la bitácora fuera de la BD, al colector del SIEM. Así la evidencia
--  sobrevive aunque alguien con permisos sobre la BD la manipule (riesgo R4
--  de docs/amenazas.md).
--
--  Lo mínimo para eso:
--  - SELECT sobre security_events.
--  - SELECT solo de (id, username, role) en users: para que una alerta diga
--    qué cuenta se ataca y si es un admin. Nada de hashes, emails ni MFA.
--  - Sin BYPASSRLS, sin escritura (default_transaction_read_only), 2 conexiones.
--  - Lee el catálogo (pg_trigger) para vigilar que los triggers de la
--    bitácora sigan activos: eso lo puede hacer cualquier rol.
--
--  Cómo se ejecuta (como superusuario, sobre la BD de la app):
--    - En Docker corre solo, después de 01_init.sql, al crear el volumen.
--    - En una BD existente: bash scripts/siem-role.sh
--  Lee SIEM_DB_PASSWORD del entorno (\getenv, psql >= 15).
-- =============================================================================

\set ON_ERROR_STOP on
\set QUIET on

\getenv siem_password SIEM_DB_PASSWORD
\if :{?siem_password}
\else
    DO $$ BEGIN RAISE EXCEPTION 'Falta la variable de entorno SIEM_DB_PASSWORD'; END $$;
\endif
SELECT length(:'siem_password') >= 16 AS pw_ok \gset
\if :pw_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'SIEM_DB_PASSWORD debe tener al menos 16 caracteres'; END $$;
\endif

BEGIN;

SET password_encryption = 'scram-sha-256';
SELECT format('CREATE ROLE kotaro_siem LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION '
              'NOBYPASSRLS NOINHERIT CONNECTION LIMIT 2 PASSWORD %L', :'siem_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kotaro_siem') \gexec
SELECT format('ALTER ROLE kotaro_siem PASSWORD %L', :'siem_password') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO kotaro_siem', current_database()) \gexec
SELECT format('ALTER ROLE kotaro_siem IN DATABASE %I SET default_transaction_read_only = on',
              current_database()) \gexec

GRANT USAGE ON SCHEMA kotaro TO kotaro_siem;
GRANT SELECT ON kotaro.security_events TO kotaro_siem;
GRANT SELECT (id, username, role) ON kotaro.users TO kotaro_siem;

COMMIT;

\echo '✔ Rol kotaro_siem listo (solo lectura de la bitácora).'
