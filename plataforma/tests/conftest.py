"""Fixtures de las pruebas de la plataforma.

Corren contra una PostgreSQL real y efímera (servicio platform-db-test),
inicializada con el mismo plataforma/db/01_init.sql que la de verdad. Antes
de nada se aplican las migraciones como platform_owner.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import URL, create_engine

from app import create_app
from app.config import Config


def run_alembic(action: str = "upgrade", target: str = "head") -> None:
    from alembic import command
    from alembic.config import Config as AlembicConfig

    saved = {k: os.environ.get(k) for k in ("DB_USER", "DB_PASSWORD")}
    os.environ["DB_USER"] = "platform_owner"
    os.environ["DB_PASSWORD"] = os.environ["PLATFORM_OWNER_DB_PASSWORD"]
    try:
        cfg = AlembicConfig(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
        getattr(command, action)(cfg, target)
    finally:
        for k, v in saved.items():
            os.environ[k] = v


run_alembic()


def _engine(config: Config, user: str, password_env: str):
    return create_engine(URL.create(
        "postgresql+psycopg", username=user, password=os.environ[password_env],
        host=config.db_host, port=config.db_port, database=config.db_name))


@pytest.fixture(scope="session")
def config() -> Config:
    return Config.from_env()


@pytest.fixture(scope="session")
def app(config):
    app = create_app(config)
    yield app
    app.extensions["kotaro.engine"].dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(scope="session")
def app_engine(app):
    return app.extensions["kotaro.engine"]


@pytest.fixture(scope="session")
def owner_engine(config):
    engine = _engine(config, "platform_owner", "PLATFORM_OWNER_DB_PASSWORD")
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def worker_engine(config):
    engine = _engine(config, "platform_worker", "PLATFORM_WORKER_DB_PASSWORD")
    yield engine
    engine.dispose()
