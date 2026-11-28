"""Rol de respaldo kotaro_backup (ISO 27002 8.13 y 5.3, segregación de funciones).

pg_dump necesita leerlo todo (incluidos los libros, protegidos por RLS), pero
si se filtra su contraseña no debe servir para modificar ni borrar nada.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import URL, create_engine, text
from sqlalchemy.exc import DBAPIError


@pytest.fixture(scope="module")
def backup_engine(config):
    engine = create_engine(URL.create(
        "postgresql+psycopg", username="kotaro_backup", password=os.environ["BACKUP_DB_PASSWORD"],
        host=config.db_host, port=config.db_port, database=config.db_name))
    yield engine
    engine.dispose()


def test_reads_every_table_bypassing_rls(backup_engine, make_user, make_book, db_scalar):
    alice, bob = make_user(), make_user()
    make_book(alice)
    make_book(bob)
    with backup_engine.connect() as conn:
        # Sin app.user_id, kotaro_app no vería ningún libro; el respaldo los ve todos.
        assert conn.execute(text("SELECT count(*) FROM kotaro.books")).scalar() == \
            db_scalar("SELECT count(*) FROM kotaro.books")
        for table in ("users", "refresh_tokens", "security_events", "alembic_version"):
            conn.execute(text(f"SELECT 1 FROM kotaro.{table} LIMIT 1"))


@pytest.mark.parametrize("sql", [
    "INSERT INTO kotaro.security_events (event_type) VALUES ('login_failed')",
    "UPDATE kotaro.users SET email = email",
    "DELETE FROM kotaro.books",
    "CREATE TABLE kotaro.x (id int)",
    "SET default_transaction_read_only = off; UPDATE kotaro.users SET email = email",
])
def test_cannot_modify_anything(backup_engine, sql):
    with pytest.raises(DBAPIError):
        with backup_engine.begin() as conn:
            for statement in sql.split(";"):
                conn.execute(text(statement))


def test_session_is_read_only_by_default(backup_engine):
    with backup_engine.connect() as conn:
        assert conn.execute(text("SHOW default_transaction_read_only")).scalar() == "on"


def test_tables_from_future_migrations_are_readable(backup_engine, owner_engine):
    # Privilegios por defecto: una tabla nueva del dueño también se respalda.
    with owner_engine.begin() as conn:
        conn.execute(text("CREATE TABLE IF NOT EXISTS kotaro.tmp_backup_check (id int)"))
    try:
        with backup_engine.connect() as conn:
            conn.execute(text("SELECT count(*) FROM kotaro.tmp_backup_check"))
    finally:
        with owner_engine.begin() as conn:
            conn.execute(text("DROP TABLE kotaro.tmp_backup_check"))
