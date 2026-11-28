"""Retención de la bitácora (migración 0004, ISO 27002 5.34 y 8.15).

La bitácora sigue siendo de solo inserción, con una única vía de borrado:
kotaro.purge_security_events(), que solo alcanza eventos de más de 180 días
y deja constancia de cada purga.

Cada prueba corre en una transacción que se deshace al final: los eventos
"viejos" que se insertan (con created_at en el pasado, algo que solo puede
hacer kotaro_owner) no quedan en la BD.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

MIN_RETENTION_DAYS = 180


@pytest.fixture
def conn(owner_engine):
    with owner_engine.connect() as conn:
        tx = conn.begin()
        yield conn
        tx.rollback()


def _event(conn, days_ago: int, event_type: str = "login_failed") -> int:
    return conn.execute(text(
        "INSERT INTO kotaro.security_events (event_type, ip, created_at) "
        "VALUES (CAST(:t AS kotaro.security_event_type), '203.0.113.7', now() - make_interval(days => :d)) "
        "RETURNING id"), {"t": event_type, "d": days_ago}).scalar_one()


def _exists(conn, event_id: int) -> bool:
    return conn.execute(text("SELECT EXISTS (SELECT 1 FROM kotaro.security_events WHERE id = :i)"),
                        {"i": event_id}).scalar_one()


def _blocked(conn, sql: str, params=None) -> None:
    """La sentencia falla con el error del trigger; se aísla con un savepoint."""
    with pytest.raises(DBAPIError, match="solo inserción"):
        with conn.begin_nested():
            conn.execute(text(sql), params or {})


def test_purge_deletes_only_events_older_than_retention(conn):
    old, older = _event(conn, 200), _event(conn, 400)
    recent, edge = _event(conn, 1), _event(conn, MIN_RETENTION_DAYS - 1)

    deleted = conn.execute(text("SELECT kotaro.purge_security_events()")).scalar_one()

    assert deleted == 2
    assert not _exists(conn, old) and not _exists(conn, older)
    assert _exists(conn, recent) and _exists(conn, edge)


def test_purge_is_itself_audited(conn):
    _event(conn, 300)
    conn.execute(text("SELECT kotaro.purge_security_events()"))

    detail = conn.execute(text(
        "SELECT detail FROM kotaro.security_events WHERE event_type = 'events_purged' "
        "ORDER BY id DESC LIMIT 1")).scalar_one()
    assert detail["deleted"] == 1
    assert detail["by"] == "kotaro_owner"
    assert detail["retention"] == "180 days"
    assert {"cutoff", "oldest_deleted"} <= detail.keys()


def test_longer_retention_keeps_more(conn):
    kept, gone = _event(conn, 200), _event(conn, 400)
    deleted = conn.execute(text("SELECT kotaro.purge_security_events(interval '365 days')")).scalar_one()
    assert deleted == 1
    assert _exists(conn, kept) and not _exists(conn, gone)


@pytest.mark.parametrize("retention", ["179 days", "1 day", "0", "-1 year"])
def test_retention_below_minimum_is_rejected(conn, retention):
    recent = _event(conn, 10)
    with pytest.raises(DBAPIError, match="retención mínima"):
        with conn.begin_nested():
            conn.execute(text("SELECT kotaro.purge_security_events(CAST(:r AS interval))"), {"r": retention})
    assert _exists(conn, recent)


def test_null_retention_is_rejected(conn):
    with pytest.raises(DBAPIError, match="retención mínima"):
        with conn.begin_nested():
            conn.execute(text("SELECT kotaro.purge_security_events(NULL)"))


def test_manual_delete_of_old_events_is_still_blocked(conn):
    # Aunque sean viejos, un DELETE fuera de la función de purga no pasa.
    old = _event(conn, 400)
    _blocked(conn, "DELETE FROM kotaro.security_events WHERE id = :i", {"i": old})
    assert _exists(conn, old)


def test_purge_flag_cannot_be_abused_to_delete_recent_events(conn):
    # Si alguien imita la marca de la función, el mínimo de 180 días se sigue
    # comprobando fila por fila en el trigger.
    recent = _event(conn, 30)
    conn.execute(text("SELECT set_config('kotaro.purging', 'on', true)"))
    _blocked(conn, "DELETE FROM kotaro.security_events WHERE id = :i", {"i": recent})
    assert _exists(conn, recent)


@pytest.mark.parametrize("sql", [
    "UPDATE kotaro.security_events SET ip = NULL WHERE id = :i",
    "TRUNCATE kotaro.security_events",
])
def test_update_and_truncate_stay_blocked_during_purge(conn, sql):
    old = _event(conn, 400)
    conn.execute(text("SELECT set_config('kotaro.purging', 'on', true)"))
    _blocked(conn, sql, {"i": old})
    assert _exists(conn, old)


def test_purge_flag_does_not_leak_after_the_function(conn):
    conn.execute(text("SELECT kotaro.purge_security_events()"))
    assert conn.execute(text("SELECT current_setting('kotaro.purging', true)")).scalar_one() == "off"


def test_only_the_owner_can_purge(owner_engine):
    with owner_engine.connect() as c:
        grantees = c.execute(text(
            "SELECT array_agg(grantee::regrole::text) FROM ("
            "  SELECT (aclexplode(proacl)).grantee FROM pg_proc"
            "  WHERE oid = 'kotaro.purge_security_events(interval)'::regprocedure) g")).scalar_one()
    assert grantees == ["kotaro_owner"]
