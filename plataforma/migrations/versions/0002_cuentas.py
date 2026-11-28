"""Cuentas, sesiones y bitácora

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28

SQL en migrations/sql/0002_cuentas.sql (docs/plataforma/modelo-datos.md).
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0002"
down_revision: Union[str, Sequence[str], None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0002_cuentas.sql"


def upgrade() -> None:
    # Tal cual al driver y sin parámetros: ni SQLAlchemy (":x") ni psycopg ("%")
    # reinterpretan el SQL. Misma conexión y transacción que la migración.
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    op.execute('DROP TABLE IF EXISTS platform.security_events, platform.refresh_tokens, platform.users CASCADE')
    op.execute('DROP FUNCTION IF EXISTS platform.current_app_user_id(), platform.register_login_failure(UUID, INET), platform.register_login_success(UUID, INET), platform.rotate_refresh_token(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, INET, TEXT), platform.revoke_token_family(UUID), platform.revoke_user_tokens(UUID), platform.purge_expired_refresh_tokens(INTERVAL), platform.purge_security_events(INTERVAL), platform.tg_users_before_update(), platform.tg_users_protect_last_admin(), platform.tg_users_admin_requires_mfa(), platform.tg_users_revoke_sessions(), platform.tg_users_log_delete(), platform.tg_refresh_tokens_before_update(), platform.tg_security_events_immutable()')
