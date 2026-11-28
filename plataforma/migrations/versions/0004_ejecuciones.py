"""Ejecuciones, hallazgos, paquetes, métricas, RLS y permisos del worker

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28

SQL en migrations/sql/0004_ejecuciones.sql (docs/plataforma/modelo-datos.md).
"""
from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0004"
down_revision: Union[str, Sequence[str], None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SQL = Path(__file__).resolve().parent.parent / "sql" / "0004_ejecuciones.sql"


def upgrade() -> None:
    # Tal cual al driver y sin parámetros: ni SQLAlchemy (":x") ni psycopg ("%")
    # reinterpretan el SQL. Misma conexión y transacción que la migración.
    with op.get_bind().connection.dbapi_connection.cursor() as cur:
        cur.execute(SQL.read_text(encoding="utf-8"))


def downgrade() -> None:
    op.execute('DROP TABLE IF EXISTS platform.daily_metrics, platform.protection_packages, platform.finding_events, platform.finding_occurrences, platform.findings, platform.finding_metrics, platform.finding_types, platform.created_resources, platform.results, platform.runs CASCADE')
    op.execute('DROP FUNCTION IF EXISTS platform.tg_runs_before_update(), platform.tg_findings_before_update(), platform.tg_packages_require_completed_run()')
    op.execute("DO $$ DECLARE t TEXT; BEGIN FOREACH t IN ARRAY ARRAY['projects','contract_versions','operations','operation_versions','identities','resources'] LOOP EXECUTE format('DROP POLICY IF EXISTS %I ON platform.%I', t || '_owner', t); EXECUTE format('DROP POLICY IF EXISTS %I ON platform.%I', t || '_worker', t); EXECUTE format('ALTER TABLE platform.%I DISABLE ROW LEVEL SECURITY', t); END LOOP; END $$")
    op.execute('REVOKE ALL ON platform.projects, platform.contract_versions, platform.operations, platform.operation_versions, platform.identities, platform.resources FROM platform_worker')
