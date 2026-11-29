"""Fase 0: el esqueleto de la plataforma arranca, falla cerrado y respeta
los privilegios mínimos desde el primer día."""

from __future__ import annotations

import os

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import create_app
from app.config import DEFAULT_LAB_TARGETS, Config, ConfigError
from app.worker import Worker


# --- Configuración -------------------------------------------------------------

@pytest.fixture
def env(monkeypatch):
    """Entorno mínimo válido; cada prueba cambia lo que necesita."""
    for name in ("KOTARO_ENV", "KOTARO_LAB_MODE", "KOTARO_LAB_TARGETS", "CORS_ORIGINS"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


class TestConfig:
    def test_missing_db_variable_refuses_to_start(self, env):
        env.delenv("DB_PASSWORD")
        with pytest.raises(ConfigError, match="DB_PASSWORD"):
            Config.from_env()

    def test_lab_mode_is_off_by_default(self, env):
        config = Config.from_env()
        assert config.lab_mode is False and config.lab_targets == ()

    def test_lab_mode_uses_the_lab_targets(self, env):
        env.setenv("KOTARO_LAB_MODE", "1")
        assert Config.from_env().lab_targets == DEFAULT_LAB_TARGETS

    def test_lab_mode_can_never_run_in_production(self, env):
        # ADR-016: el modo laboratorio salta la verificación de propiedad.
        env.setenv("KOTARO_ENV", "production")
        env.setenv("KOTARO_LAB_MODE", "1")
        with pytest.raises(ConfigError, match="production"):
            Config.from_env()

    @pytest.mark.parametrize("target", ["http://vampi:5000", "vampi/../x", "a b", "-x:1", "x:123456"])
    def test_invalid_lab_targets_are_rejected(self, env, target):
        env.setenv("KOTARO_LAB_MODE", "1")
        env.setenv("KOTARO_LAB_TARGETS", target)
        with pytest.raises(ConfigError, match="KOTARO_LAB_TARGETS"):
            Config.from_env()

    @pytest.mark.parametrize("name, value", [("KOTARO_ENV", "staging"), ("KOTARO_LAB_MODE", "quizas"),
                                             ("CORS_ORIGINS", "*"), ("DB_PORT", "0")])
    def test_invalid_values_are_rejected(self, env, name, value):
        env.setenv(name, value)
        with pytest.raises(ConfigError):
            Config.from_env()


# --- Sondas y respuestas ---------------------------------------------------------

class TestHttp:
    def test_health(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        assert r.get_json()["status"] == "ok"
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert len(r.headers["X-Request-ID"]) == 32

    def test_ready_with_the_database(self, client):
        assert client.get("/health/ready").get_json() == {"status": "ready"}

    def test_ready_without_the_database_is_503(self, config):
        down = Config(**{**config.__dict__, "db_host": "127.0.0.1", "db_port": 1})
        app = create_app(down)
        try:
            r = app.test_client().get("/health/ready")
            assert r.status_code == 503 and r.headers["Retry-After"] == "5"
            assert set(r.get_json()) == {"type", "title", "status", "code", "request_id"}  # sin detalles internos
        finally:
            app.extensions["kotaro.engine"].dispose()

    def test_unknown_route_is_a_generic_json_404(self, client):
        r = client.get("/no-existe")
        assert r.status_code == 404 and r.mimetype == "application/problem+json"
        assert set(r.get_json()) == {"type", "title", "status", "code", "request_id"}

    def test_wrong_method_is_405(self, client):
        r = client.post("/health")
        assert r.status_code == 405 and "GET" in r.headers["Allow"]


# --- Base de datos ---------------------------------------------------------------

@pytest.mark.parametrize("engine_name", ["app_engine", "worker_engine"])
@pytest.mark.parametrize("sql", [
    "CREATE TABLE platform.x (id int)",
    "CREATE TABLE public.x (id int)",
    "CREATE FUNCTION platform.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    "SELECT * FROM platform.alembic_version",
    "CREATE SCHEMA otro",
])
def test_app_and_worker_have_no_ddl(request, engine_name, sql):
    engine = request.getfixturevalue(engine_name)
    with pytest.raises(DBAPIError):
        with engine.begin() as conn:
            conn.execute(text(sql))


def test_schema_belongs_to_the_owner(owner_engine):
    with owner_engine.connect() as conn:
        owner = conn.execute(text("SELECT nspowner::regrole::text FROM pg_namespace "
                                  "WHERE nspname = 'platform'")).scalar_one()
    assert owner == "platform_owner"


def test_migrations_are_applied(owner_engine):
    with owner_engine.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM platform.alembic_version")).scalar_one() == "0010"


@pytest.mark.parametrize("engine_name, timeout", [("app_engine", "5s"), ("worker_engine", "15s")])
def test_session_limits_per_role(request, engine_name, timeout):
    with request.getfixturevalue(engine_name).connect() as conn:
        assert conn.execute(text("SHOW statement_timeout")).scalar_one() == timeout
        assert conn.execute(text("SHOW search_path")).scalar_one() == "platform, extensions"


def test_roles_are_not_privileged(owner_engine):
    with owner_engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles "
            "WHERE rolname LIKE 'platform_%' ORDER BY rolname")).all()
    assert [r[0] for r in rows] == ["platform_app", "platform_owner", "platform_worker"]
    assert not any(any(r[1:]) for r in rows)


# --- Worker ------------------------------------------------------------------------

def _connect(config):
    return lambda: psycopg.connect(host=config.db_host, port=config.db_port, dbname=config.db_name,
                                   user="platform_worker", password=os.environ["PLATFORM_WORKER_DB_PASSWORD"])


class TestWorker:
    def test_tick_checks_the_database_and_beats(self, config, tmp_path):
        worker = Worker(_connect(config), tmp_path)
        try:
            assert worker.tick() == 0
            assert (tmp_path / "alive").exists()
        finally:
            worker.close()

    def test_database_down_raises_so_the_loop_retries(self, config):
        worker = Worker(lambda: psycopg.connect(host="127.0.0.1", port=1, connect_timeout=2,
                                                dbname="x", user="x", password="x"))
        with pytest.raises(psycopg.OperationalError):
            worker.tick()

    def test_stop_ends_the_loop(self, config):
        worker = Worker(_connect(config))
        worker.stop()
        assert worker.running is False
        worker.close()
