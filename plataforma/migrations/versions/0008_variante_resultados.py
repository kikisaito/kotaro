"""Variante en los resultados: varias comprobaciones por celda (fase 7)

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-28

SQL en migrations/sql/0008_variante_resultados.sql.
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0008"
down_revision: Union[str, Sequence[str], None] = "0007"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0008_variante_resultados.sql"


def upgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    # Se conserva una fila por celda (la primera variante) antes de restaurar la clave anterior.
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute("""
            DELETE FROM platform.results r USING platform.results k
             WHERE r.run_id = k.run_id AND r.module = k.module AND r.identity_id = k.identity_id
               AND r.operation_id IS NOT DISTINCT FROM k.operation_id AND r.variant > k.variant;
            ALTER TABLE platform.results DROP CONSTRAINT res_cell_uk;
            ALTER TABLE platform.results DROP CONSTRAINT res_variant_ck;
            ALTER TABLE platform.results DROP COLUMN variant;
            ALTER TABLE platform.results ADD CONSTRAINT res_cell_uk
                UNIQUE NULLS NOT DISTINCT (run_id, module, operation_id, identity_id);
        """)
