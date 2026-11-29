"""Panel del administrador: bitácora por función con comprobación de rol (fase 12)

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-28

SQL en migrations/sql/0010_panel_admin.sql.
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0010"
down_revision: Union[str, Sequence[str], None] = "0009"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0010_panel_admin.sql"


def upgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute("DROP FUNCTION platform.admin_audit_log(integer, bigint, text, uuid, timestamptz)")
