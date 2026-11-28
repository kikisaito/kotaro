"""Punto de partida de la plataforma (fase 0)

Revision ID: 0001
Revises:
Create Date: 2026-11-28

Los roles (platform_owner, platform_app, platform_worker), el esquema
platform y las extensiones los crea plataforma/db/01_init.sql. Esta revisión
solo marca el punto de partida; las tablas llegan en la fase 1.
"""
from typing import Sequence, Union

revision: str = "0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
