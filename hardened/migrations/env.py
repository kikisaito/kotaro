"""Entorno de Alembic.

- Se conecta como kotaro_owner (dueño del esquema), nunca como kotaro_app.
- La tabla alembic_version vive en el esquema kotaro y no se otorga a nadie:
  la API no puede leerla ni modificarla.
- El esquema inicial lo crea hardened/db/01_init.sql; la primera revisión
  (0001_baseline) solo marca ese punto de partida.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import URL, create_engine, pool

from app.models import SCHEMA, Base

config = context.config
if config.config_file_name is not None:
    # disable_existing_loggers=False: sin esto, fileConfig() apaga todos los
    # loggers ya creados (p. ej. kotaro.security) si Alembic corre dentro de
    # otro proceso, como el de las pruebas.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Falta la variable de entorno {name}")
    return value


def database_url() -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=_required("DB_USER"),
        password=_required("DB_PASSWORD"),
        host=_required("DB_HOST"),
        port=int(os.environ.get("DB_PORT", "5432")),
        database=_required("DB_NAME"),
    )


def include_name(name, type_, parent_names):
    # Autogenerate solo mira el esquema kotaro (no public ni extensions).
    if type_ == "schema":
        return name == SCHEMA
    return True


COMMON = dict(
    target_metadata=target_metadata,
    version_table_schema=SCHEMA,
    include_schemas=True,
    include_name=include_name,
    compare_type=True,
)


def run_migrations_offline() -> None:
    context.configure(url=database_url().render_as_string(hide_password=True),
                      literal_binds=True, **COMMON)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(
        database_url(),
        poolclass=pool.NullPool,
        connect_args={"application_name": "kotaro-migrate", "connect_timeout": 5},
    )
    with engine.connect() as connection:
        context.configure(connection=connection, **COMMON)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
