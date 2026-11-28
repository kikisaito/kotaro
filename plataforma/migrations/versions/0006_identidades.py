"""Identidades: la API genera el id antes de insertar (fase 5)

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-28

SQL en migrations/sql/0006_identidades.sql.
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0006"
down_revision: Union[str, Sequence[str], None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0006_identidades.sql"


def upgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    op.execute("REVOKE INSERT (id) ON platform.identities FROM platform_app")
