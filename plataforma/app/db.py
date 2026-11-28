"""Engine y sesión de SQLAlchemy (copia de hardened/app/db.py, ADR-015).

- La API se conecta como platform_app (privilegios mínimos, ver db/01_init.sql).
- Una sesión por petición, guardada en `g` y cerrada en teardown.
- Regla de oro: cero SQL armado con f-strings o concatenación. Todo pasa por
  el ORM o por text() con parámetros.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from flask import Flask, current_app, g
from sqlalchemy import URL, create_engine, literal, text
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.engine import Engine
from sqlalchemy.types import TIMESTAMP
from sqlalchemy.orm import Session, sessionmaker

from .config import Config

_ENGINE_KEY = "kotaro.engine"
_SESSIONMAKER_KEY = "kotaro.sessionmaker"


def build_engine(config: Config) -> Engine:
    url = URL.create(
        "postgresql+psycopg",
        username=config.db_user,
        password=config.db_password,
        host=config.db_host,
        port=config.db_port,
        database=config.db_name,
    )
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        pool_recycle=1800,
        connect_args={"application_name": "kotaro-platform-api", "connect_timeout": 5},
    )


def init_db(app: Flask, config: Config) -> None:
    engine = build_engine(config)
    app.extensions[_ENGINE_KEY] = engine
    app.extensions[_SESSIONMAKER_KEY] = sessionmaker(bind=engine, expire_on_commit=False)

    @app.teardown_appcontext
    def _close_session(exc: BaseException | None) -> None:
        session: Session | None = g.pop("db_session", None)
        if session is not None:
            if exc is not None:
                session.rollback()
            session.close()


def get_session() -> Session:
    """Sesión de la petición actual (se crea la primera vez que se pide)."""
    if "db_session" not in g:
        g.db_session = current_app.extensions[_SESSIONMAKER_KEY]()
    return g.db_session


def inet(value: str | None):
    """Parámetro tipado como INET para las funciones de la BD.

    Sin esto el dialecto psycopg lo envía como ::VARCHAR y PostgreSQL no
    encuentra la función (no hay cast implícito de varchar a inet).
    """
    return literal(value, INET)


def timestamptz(value: datetime):
    """Parámetro tipado como timestamptz (no como timestamp sin zona)."""
    return literal(value, TIMESTAMP(timezone=True))


def set_rls_user(session: Session, user_id: uuid.UUID) -> None:
    """Fija el usuario para Row-Level Security en la transacción actual.

    Obligatorio antes de tocar `books`: sin esto la BD no devuelve filas.
    El tercer argumento `true` limita la variable a esta transacción, así que
    no se filtra a otra petición que reutilice la conexión del pool.
    """
    session.execute(
        text("SELECT set_config('app.user_id', :uid, true)"), {"uid": str(user_id)}
    )
