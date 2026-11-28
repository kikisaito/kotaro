"""FK internas del proyecto en cascada (encontrado en la fase 6)

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-28

SQL en migrations/sql/0007_cascada_interna.sql.
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0007"
down_revision: Union[str, Sequence[str], None] = "0006"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0007_cascada_interna.sql"


def upgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    # Vuelve a NO ACTION (el estado de 0003/0004).
    sql = SQL.read_text(encoding="utf-8").replace(" ON DELETE CASCADE'", "'")
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(sql)
