"""La BD como primera línea de defensa: privilegios mínimos, RLS y bitácora.

Se conecta con el mismo engine de la app (kotaro_app).
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError


def _app_exec(app_engine, sql, params=None):
    with app_engine.begin() as conn:
        return conn.execute(text(sql), params or {})


@pytest.mark.parametrize("sql", [
    "CREATE TABLE kotaro.x (id int)",
    "CREATE TABLE public.x (id int)",
    "DROP TABLE kotaro.books",
    "CREATE FUNCTION kotaro.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    "SELECT count(*) FROM kotaro.security_events",
    "TRUNCATE kotaro.users",
    "SELECT kotaro.purge_expired_refresh_tokens()",
    "SELECT kotaro.purge_security_events()",
    "SELECT * FROM kotaro.alembic_version",
])
def test_app_role_cannot(app_engine, sql):
    with pytest.raises(DBAPIError):
        _app_exec(app_engine, sql)


def test_app_role_cannot_write_role_column(app_engine):
    with pytest.raises(DBAPIError, match="permission denied"):
        _app_exec(app_engine,
                  "INSERT INTO kotaro.users (username, email, password_hash, role) "
                  "VALUES ('mal', 'mal@example.com', '$argon2id$' || repeat('x', 80), 'admin')")


def test_rls_without_user_returns_nothing(app_engine, make_user, make_book):
    make_book(make_user())
    assert _app_exec(app_engine, "SELECT count(*) FROM kotaro.books").scalar() == 0


def test_rls_scopes_to_the_given_user(app_engine, make_user, make_book):
    alice, bob = make_user(), make_user()
    make_book(alice)
    make_book(bob, title="de-bob")
    with app_engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.user_id', :u, true)"), {"u": str(alice.id)})
        assert conn.execute(text("SELECT count(*) FROM kotaro.books")).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM kotaro.books WHERE title = 'de-bob'")).scalar() == 0
        with pytest.raises(DBAPIError, match="row-level security"):
            conn.execute(text("INSERT INTO kotaro.books (owner_id, title, secret_enc) "
                              "VALUES (:o, 't', decode(repeat('00', 40), 'hex'))"),
                         {"o": bob.id})


def test_plaintext_password_is_rejected_by_check(owner_engine):
    with pytest.raises(DBAPIError, match="users_password_hash_ck"):
        with owner_engine.begin() as conn:
            conn.execute(text("INSERT INTO kotaro.users (username, email, password_hash) "
                              "VALUES ('plano', 'plano@example.com', 'secreto123')"))


@pytest.mark.parametrize("sql", [
    "UPDATE kotaro.security_events SET path = 'x'",
    "DELETE FROM kotaro.security_events",
    "TRUNCATE kotaro.security_events",
])
def test_security_events_are_append_only_even_for_owner(owner_engine, sql):
    # Los triggers de UPDATE/DELETE son por fila: hace falta al menos una.
    with owner_engine.begin() as conn:
        conn.execute(text("INSERT INTO kotaro.security_events (event_type) VALUES ('login_failed')"))
    with pytest.raises(DBAPIError, match="solo inserción"):
        with owner_engine.begin() as conn:
            conn.execute(text(sql))


def test_book_owner_is_immutable(owner_engine, make_user, make_book):
    alice, bob = make_user(), make_user()
    book = make_book(alice)
    with pytest.raises(DBAPIError, match="inmutables"):
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.books SET owner_id = :b WHERE title = :t"),
                         {"b": bob.id, "t": book["title"]})
