"""MFA con TOTP; obligatorio para administradores

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28

- Columnas de MFA en users. El secreto TOTP se guarda cifrado con AES-256-GCM
  (BYTEA, la llave vive fuera de la BD: app/security/crypto.py).
- CHECK de coherencia: hay secreto si y solo si el MFA está activo.
- totp_last_step: último paso de tiempo aceptado (anti-repetición).
- Trigger: un administrador SIEMPRE tiene MFA activo. Lo exige la BD, así que
  ni kotaro_owner puede crear o promover un admin sin segundo factor, ni
  desactivarle el MFA (ISO 27002 8.2 y 8.5).
- Eventos nuevos en la bitácora: mfa_enabled, mfa_disabled, mfa_failed.
- kotaro_app solo puede escribir las columnas de MFA que necesita.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "0002"
down_revision: Union[str, Sequence[str], None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    for value in ("mfa_enabled", "mfa_disabled", "mfa_failed"):
        op.execute(f"ALTER TYPE kotaro.security_event_type ADD VALUE IF NOT EXISTS '{value}'")

    op.execute("""
        ALTER TABLE kotaro.users
            ADD COLUMN totp_secret    BYTEA,
            ADD COLUMN totp_pending   BYTEA,
            ADD COLUMN mfa_enabled_at TIMESTAMPTZ,
            ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0,
            ADD CONSTRAINT users_mfa_consistent_ck
                CHECK ((mfa_enabled_at IS NULL) = (totp_secret IS NULL)),
            ADD CONSTRAINT users_totp_size_ck
                CHECK (octet_length(totp_secret) <= 256 AND octet_length(totp_pending) <= 256),
            ADD CONSTRAINT users_totp_step_ck CHECK (totp_last_step >= 0)
    """)

    op.execute("""
        CREATE FUNCTION kotaro.tg_users_admin_requires_mfa()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = kotaro, extensions, pg_temp
        AS $$
        BEGIN
            IF NEW.role = 'admin' AND NEW.mfa_enabled_at IS NULL THEN
                RAISE EXCEPTION 'Un administrador debe tener el segundo factor (MFA) activo'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER users_admin_requires_mfa
            BEFORE INSERT OR UPDATE OF role, mfa_enabled_at, totp_secret ON kotaro.users
            FOR EACH ROW EXECUTE FUNCTION kotaro.tg_users_admin_requires_mfa()
    """)
    op.execute("REVOKE ALL ON FUNCTION kotaro.tg_users_admin_requires_mfa() FROM PUBLIC")

    op.execute("""
        GRANT UPDATE (totp_secret, totp_pending, mfa_enabled_at, totp_last_step)
            ON kotaro.users TO kotaro_app
    """)

    # Administradores que ya existían sin MFA: no se pueden "arreglar" desde
    # aquí (no hay secreto que darles). Se avisa; la API les niega las
    # funciones de admin hasta que lo activen.
    op.execute("""
        DO $$
        DECLARE n INTEGER;
        BEGIN
            SELECT count(*) INTO n FROM kotaro.users WHERE role = 'admin' AND mfa_enabled_at IS NULL;
            IF n > 0 THEN
                RAISE WARNING '% administrador(es) sin MFA: no podrán usar funciones de admin hasta activarlo', n;
            END IF;
        END $$
    """)


def downgrade() -> None:
    op.execute("REVOKE UPDATE (totp_secret, totp_pending, mfa_enabled_at, totp_last_step) "
               "ON kotaro.users FROM kotaro_app")
    op.execute("DROP TRIGGER IF EXISTS users_admin_requires_mfa ON kotaro.users")
    op.execute("DROP FUNCTION IF EXISTS kotaro.tg_users_admin_requires_mfa()")
    op.execute("""
        ALTER TABLE kotaro.users
            DROP CONSTRAINT IF EXISTS users_totp_step_ck,
            DROP CONSTRAINT IF EXISTS users_totp_size_ck,
            DROP CONSTRAINT IF EXISTS users_mfa_consistent_ck,
            DROP COLUMN IF EXISTS totp_last_step,
            DROP COLUMN IF EXISTS mfa_enabled_at,
            DROP COLUMN IF EXISTS totp_pending,
            DROP COLUMN IF EXISTS totp_secret
    """)
    # Los valores agregados al enum no se pueden quitar en PostgreSQL; quedan sin uso.
