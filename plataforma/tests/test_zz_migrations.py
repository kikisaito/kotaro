"""Las migraciones se pueden deshacer y rehacer (va al final: cambia el esquema)."""

from __future__ import annotations

from sqlalchemy import text

from .conftest import run_alembic

TABLES = {"users", "refresh_tokens", "security_events", "projects", "contract_versions", "operations",
          "operation_versions", "identities", "resources", "runs", "results", "created_resources",
          "finding_types", "findings", "finding_occurrences", "finding_events", "protection_packages",
          "finding_metrics", "daily_metrics"}


def _tables(owner_engine) -> set[str]:
    with owner_engine.connect() as c:
        return set(c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'platform'")).scalars())


def test_all_tables_of_the_model_exist(owner_engine):
    assert TABLES <= _tables(owner_engine)


def test_downgrade_to_baseline_and_back(owner_engine):
    # Con datos de las pruebas anteriores dentro: la bajada debe funcionar igual.
    run_alembic("downgrade", "0001")
    try:
        assert not (TABLES & _tables(owner_engine))
    finally:
        run_alembic("upgrade", "head")
    assert TABLES <= _tables(owner_engine)
    with owner_engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM platform.finding_types")).scalar_one() == 24
