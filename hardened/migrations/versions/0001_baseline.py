"""Baseline: esquema creado por hardened/db/01_init.sql

Revision ID: 0001
Revises:
Create Date: 2026-11-27

No crea nada. El esquema inicial (tablas, triggers, RLS y permisos) lo crea
01_init.sql al inicializar el volumen de PostgreSQL. Esta revisión solo marca
ese punto de partida, para que las migraciones siguientes tengan una base.

Comprueba que el esquema exista: si 01_init.sql no corrió, falla en lugar de
dejar una BD a medias marcada como migrada.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

EXPECTED_TABLES = {"users", "books", "refresh_tokens", "security_events"}


def upgrade() -> None:
    found = set(
        op.get_bind()
        .execute(sa.text("SELECT tablename FROM pg_tables WHERE schemaname = 'kotaro'"))
        .scalars()
    )
    missing = EXPECTED_TABLES - found
    if missing:
        raise RuntimeError(
            f"Faltan tablas del esquema inicial: {sorted(missing)}. "
            "¿Corrió hardened/db/01_init.sql al crear el volumen?"
        )


def downgrade() -> None:
    pass
