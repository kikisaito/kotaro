"""La migración 0004 es reversible: el downgrade vuelve a la bitácora sin purga.

Va al final de la suite (zz) porque cambia el esquema y lo restaura.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from .conftest import run_alembic


def _purge_exists(db_scalar) -> bool:
    return db_scalar("SELECT to_regprocedure('kotaro.purge_security_events(interval)') IS NOT NULL")


def test_downgrade_removes_purge_and_upgrade_restores_it(db_scalar, owner_engine):
    run_alembic("downgrade", "0003")
    try:
        assert not _purge_exists(db_scalar)
        # Sin la 0004, ni siquiera un evento viejo con la marca se puede borrar.
        with owner_engine.connect() as conn:
            tx = conn.begin()
            conn.execute(text("INSERT INTO kotaro.security_events (event_type, created_at) "
                              "VALUES ('login_failed', now() - interval '400 days')"))
            conn.execute(text("SELECT set_config('kotaro.purging', 'on', true)"))
            with pytest.raises(DBAPIError, match="solo inserción"):
                with conn.begin_nested():
                    conn.execute(text("DELETE FROM kotaro.security_events "
                                      "WHERE created_at < now() - interval '399 days'"))
            tx.rollback()
    finally:
        run_alembic("upgrade", "head")
    assert _purge_exists(db_scalar)
