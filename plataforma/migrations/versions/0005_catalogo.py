"""Catálogo inicial de tipos de hallazgo

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28

SQL en migrations/sql/0005_catalogo.sql (docs/plataforma/modelo-datos.md).
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0005"
down_revision: Union[str, Sequence[str], None] = "0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0005_catalogo.sql"


def upgrade() -> None:
    # Tal cual al driver y sin parámetros: ni SQLAlchemy (":x") ni psycopg ("%")
    # reinterpretan el SQL. Misma conexión y transacción que la migración.
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    # Solo los tipos sin hallazgos: los que ya se usan siguen siendo la huella de
    # hallazgos existentes (la FK impediría borrarlos, y no se pierden datos).
    op.execute('DELETE FROM platform.finding_types WHERE code NOT IN '
               '(SELECT DISTINCT finding_type FROM platform.findings)')
