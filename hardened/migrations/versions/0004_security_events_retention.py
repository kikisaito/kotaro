"""Retención de la bitácora de seguridad: 6 meses y purga controlada

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28

ISO 27002 5.34 (privacidad) y 8.15 (registro); basado en la ADR-015 de
hindama. La bitácora guarda IPs, que son datos personales: no se pueden
conservar sin plazo (minimización). Pero tampoco se puede abrir un DELETE
libre, porque la bitácora es la evidencia de los incidentes.

- kotaro.purge_security_events(retención): única vía de borrado. Borra solo
  los eventos más viejos que la retención, que nunca puede bajar de 180 días,
  y deja constancia en la propia bitácora (evento events_purged con cuántos,
  hasta qué fecha y quién). Solo la ejecuta kotaro_owner (vía cron).
- El trigger de solo inserción acepta un DELETE únicamente si viene de esa
  función (marca local a la transacción) y la fila tiene más de 180 días.
  Esa comprobación es independiente del parámetro: ni un error en la llamada
  ni un DELETE manual del owner pueden borrar eventos recientes.
- UPDATE y TRUNCATE siguen prohibidos para todos.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "0004"
down_revision: Union[str, Sequence[str], None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Mínimo legal/operativo: 6 meses de evidencia. Debe coincidir con
# docs/politicas.md y con MIN_RETENTION en las pruebas.
MIN_RETENTION = "180 days"

_IMMUTABLE_ORIGINAL = """
CREATE OR REPLACE FUNCTION kotaro.tg_security_events_immutable()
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
$$
"""


def upgrade() -> None:
    op.execute("ALTER TYPE kotaro.security_event_type ADD VALUE IF NOT EXISTS 'events_purged'")

    op.execute(f"""
        CREATE OR REPLACE FUNCTION kotaro.tg_security_events_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = kotaro, extensions, pg_temp
        AS $$
        BEGIN
            -- Excepción 1: el ON DELETE SET NULL de la FK user_id (ver 01_init.sql).
            IF TG_OP = 'UPDATE'
               AND pg_trigger_depth() > 1
               AND OLD.user_id IS NOT NULL
               AND NEW.user_id IS NULL
               AND (NEW.id, NEW.event_type, NEW.ip, NEW.path, NEW.detail, NEW.created_at)
                   IS NOT DISTINCT FROM
                   (OLD.id, OLD.event_type, OLD.ip, OLD.path, OLD.detail, OLD.created_at) THEN
                RETURN NEW;
            END IF;

            -- Excepción 2: la purga por retención. Solo desde purge_security_events
            -- y solo filas más viejas que el mínimo, se pida lo que se pida.
            IF TG_OP = 'DELETE'
               AND current_setting('kotaro.purging', true) = 'on'
               AND OLD.created_at < now() - interval '{MIN_RETENTION}' THEN
                RETURN OLD;
            END IF;

            RAISE EXCEPTION 'security_events es de solo inserción (% bloqueado)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
    """)

    op.execute(f"""
        CREATE FUNCTION kotaro.purge_security_events(
            p_retention INTERVAL DEFAULT interval '{MIN_RETENTION}')
        RETURNS INTEGER
        LANGUAGE plpgsql
        SET search_path = kotaro, extensions, pg_temp
        AS $$
        DECLARE
            v_cutoff TIMESTAMPTZ;
            v_oldest TIMESTAMPTZ;
            v_count  INTEGER;
        BEGIN
            IF p_retention IS NULL OR p_retention < interval '{MIN_RETENTION}' THEN
                RAISE EXCEPTION 'La retención mínima de la bitácora es {MIN_RETENTION} (se pidió %)', p_retention
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;

            v_cutoff := now() - p_retention;
            SELECT min(created_at) INTO v_oldest
              FROM kotaro.security_events WHERE created_at < v_cutoff;

            PERFORM set_config('kotaro.purging', 'on', true);
            DELETE FROM kotaro.security_events WHERE created_at < v_cutoff;
            GET DIAGNOSTICS v_count = ROW_COUNT;
            PERFORM set_config('kotaro.purging', 'off', true);

            -- La purga también es un evento auditable (también cuando no borra nada,
            -- así se ve que el mantenimiento corre).
            INSERT INTO kotaro.security_events (event_type, detail)
            VALUES ('events_purged', jsonb_build_object(
                'deleted', v_count,
                'retention', p_retention::text,
                'cutoff', v_cutoff,
                'oldest_deleted', v_oldest,
                'by', session_user));
            RETURN v_count;
        END;
        $$
    """)
    op.execute("REVOKE ALL ON FUNCTION kotaro.purge_security_events(INTERVAL) FROM PUBLIC")
    op.execute("COMMENT ON FUNCTION kotaro.purge_security_events(INTERVAL) IS "
               f"'Única vía de borrado de la bitácora: eventos más viejos que la retención (mínimo {MIN_RETENTION}). Solo kotaro_owner.'")
    op.execute("COMMENT ON TABLE kotaro.security_events IS "
               "'Append-only: los triggers impiden UPDATE, DELETE y TRUNCATE, salvo el SET NULL de la FK "
               f"al borrar un usuario y la purga por retención (purge_security_events, mínimo {MIN_RETENTION}).'")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS kotaro.purge_security_events(INTERVAL)")
    op.execute(_IMMUTABLE_ORIGINAL)
    op.execute("COMMENT ON TABLE kotaro.security_events IS "
               "'Append-only: los triggers impiden UPDATE, DELETE y TRUNCATE (salvo el SET NULL de la FK al borrar un usuario).'")
    # El valor 'events_purged' del enum no se puede quitar en PostgreSQL; queda sin uso.
