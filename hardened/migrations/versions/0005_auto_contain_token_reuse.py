"""Contención automática del reuso de refresh token (riesgo R1)

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28

Lección L2 del simulacro SIM-2026-001 (docs/simulacros/): al detectar un
reuso, la BD revocaba la familia de refresh tokens, pero el ACCESS token que
el atacante ya había obtenido seguía sirviendo hasta 15 min, hasta que una
persona ejecutara scripts/ir/revoke-user.sh.

- users.sessions_valid_after: "sesiones válidas desde". La API rechaza todo
  access token emitido hasta ese instante (decorators.load_current_user).
  Es independiente de password_changed_at: cortar sesiones no es cambiar la
  contraseña.
- rotate_refresh_token, ante un reuso y en la misma transacción:
  1. revoca TODOS los refresh tokens del usuario (no solo la familia: quien
     robó uno pudo robar más),
  2. fija sessions_valid_after = now() (mata los access tokens vigentes,
     también el del atacante),
  3. registra token_reuse con contained = true y cuánto revocó.
  No bloquea la cuenta: la víctima vuelve a iniciar sesión con su contraseña,
  que el atacante (que solo tenía un token) no conoce.
- kotaro_app puede escribir solo esa columna (la función corre con sus
  permisos). Lo peor que puede hacer con ella es cerrar sesiones.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "0005"
down_revision: Union[str, Sequence[str], None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_HEAD = """
CREATE OR REPLACE FUNCTION kotaro.rotate_refresh_token(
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
    v_revoked INTEGER;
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
"""

_REUSE_NEW = """
        -- Reuso: alguien tiene una copia del token. Contención automática:
        -- se cortan TODAS las sesiones del usuario, refresh y access.
        UPDATE kotaro.refresh_tokens
           SET revoked_at = now()
         WHERE user_id = r.user_id
           AND revoked_at IS NULL;
        GET DIAGNOSTICS v_revoked = ROW_COUNT;

        UPDATE kotaro.users
           SET sessions_valid_after = now()
         WHERE id = r.user_id;

        INSERT INTO kotaro.security_events (event_type, user_id, ip, detail)
        VALUES ('token_reuse', r.user_id, p_ip,
                jsonb_build_object('jti', p_old_jti, 'family_id', r.family_id,
                                   'contained', true, 'refresh_revoked', v_revoked,
                                   'access_tokens', 'invalidated'));
        RETURN QUERY SELECT 'reuse'::text, r.user_id, r.family_id;
        RETURN;
    END IF;
"""

_REUSE_OLD = """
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
"""

_TAIL = """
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
$$
"""


def upgrade() -> None:
    op.execute("ALTER TABLE kotaro.users ADD COLUMN sessions_valid_after TIMESTAMPTZ")
    op.execute("COMMENT ON COLUMN kotaro.users.sessions_valid_after IS "
               "'Se rechaza todo access token emitido hasta este instante (contención de incidentes).'")
    op.execute("GRANT UPDATE (sessions_valid_after) ON kotaro.users TO kotaro_app")
    op.execute(_HEAD + _REUSE_NEW + _TAIL)


def downgrade() -> None:
    op.execute(_HEAD.replace("    v_revoked INTEGER;\n", "") + _REUSE_OLD + _TAIL)
    op.execute("REVOKE UPDATE (sessions_valid_after) ON kotaro.users FROM kotaro_app")
    op.execute("ALTER TABLE kotaro.users DROP COLUMN sessions_valid_after")
