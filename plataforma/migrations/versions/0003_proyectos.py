"""Proyecto, contrato, política, identidades y recursos

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28

SQL en migrations/sql/0003_proyectos.sql (docs/plataforma/modelo-datos.md).
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0003"
down_revision: Union[str, Sequence[str], None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0003_proyectos.sql"


def upgrade() -> None:
    # Tal cual al driver y sin parámetros: ni SQLAlchemy (":x") ni psycopg ("%")
    # reinterpretan el SQL. Misma conexión y transacción que la migración.
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    op.execute('DROP TABLE IF EXISTS platform.resources, platform.identities, platform.operation_versions, platform.operations, platform.contract_versions, platform.projects CASCADE')
    op.execute('DROP FUNCTION IF EXISTS platform.tg_projects_require_terms(), platform.tg_projects_before_update(), platform.tg_next_number(), platform.tg_immutable(), platform.tg_projects_anonymous_identity()')
