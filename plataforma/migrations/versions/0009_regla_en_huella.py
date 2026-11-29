"""Regla del escáner y celda en la huella de los hallazgos (fase 9)

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-28

SQL en migrations/sql/0009_regla_en_huella.sql.
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0009"
down_revision: Union[str, Sequence[str], None] = "0008"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0009_regla_en_huella.sql"


def upgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def _old_trigger() -> str:
    """La función del trigger tal como la dejó 0004 (sin regla ni celda en la huella)."""
    src = (SQL.parent / "0004_ejecuciones.sql").read_text(encoding="utf-8")
    start = src.index("CREATE FUNCTION platform.tg_findings_before_update()")
    end = src.index("END $$;", start) + len("END $$;")
    return src[start:end].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def downgrade() -> None:
    # Vuelve a la huella sin regla: se conserva un hallazgo por huella antigua (el más antiguo).
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(_old_trigger())
        cur.execute("""
            DELETE FROM platform.findings f USING platform.findings k
             WHERE f.project_id = k.project_id AND f.module = k.module AND f.finding_type = k.finding_type
               AND f.operation_id IS NOT DISTINCT FROM k.operation_id AND f.identity_id = k.identity_id
               AND (f.detected_at, f.id) > (k.detected_at, k.id);
            ALTER TABLE platform.findings DROP CONSTRAINT fd_fingerprint_uk;
            ALTER TABLE platform.findings DROP CONSTRAINT fd_rule_ck;
            ALTER TABLE platform.findings DROP CONSTRAINT fd_cell_variant_ck;
            ALTER TABLE platform.findings DROP COLUMN rule;
            ALTER TABLE platform.findings DROP COLUMN cell_variant;
            ALTER TABLE platform.findings ADD CONSTRAINT fd_fingerprint_uk
                UNIQUE NULLS NOT DISTINCT (project_id, module, finding_type, operation_id, identity_id);
        """)
