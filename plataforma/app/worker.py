"""Worker del motor de auditoría (ADR-017).

    python -m app.worker        # servicio "platform-worker" de docker-compose

Cada vuelta:
1. Reconcilia: una ejecución `running` sin latido hace más de 60 s quedó
   huérfana (el worker murió) y pasa a failed / worker_lost; una `queued` que
   lleva más de 10 min sin que nadie la tome, a failed / lost_in_queue. Sus
   recursos creados pendientes se marcan como no borrados.
2. Toma la ejecución en cola más antigua con SELECT ... FOR UPDATE SKIP
   LOCKED: varios workers nunca toman la misma.
3. La ejecuta (engine/runner.py).

Corre aparte de la API, con su propio rol de BD (platform_worker) y límite de
memoria: una ejecución dura minutos y no puede bloquear a Gunicorn.
"""

from __future__ import annotations

import logging
import os
import signal
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import psycopg

log = logging.getLogger("kotaro.worker")

HEARTBEAT_TIMEOUT = "60 seconds"
QUEUE_TIMEOUT = "10 minutes"

RECONCILE_SQL = f"""
    WITH lost AS (
        UPDATE platform.runs SET status = 'failed', end_reason = 'worker_lost', finished_at = now()
         WHERE status = 'running' AND heartbeat_at < now() - interval '{HEARTBEAT_TIMEOUT}'
        RETURNING id
    ), stale AS (
        UPDATE platform.runs SET status = 'failed', end_reason = 'lost_in_queue', finished_at = now()
         WHERE status = 'queued' AND created_at < now() - interval '{QUEUE_TIMEOUT}'
        RETURNING id
    ), orphans AS (
        UPDATE platform.created_resources SET status = 'failed', attempts = 3, last_error = 'worker_lost'
         WHERE status = 'pending' AND run_id IN (SELECT id FROM lost)
        RETURNING id
    )
    SELECT (SELECT count(*) FROM lost) AS lost, (SELECT count(*) FROM stale) AS stale
"""

CLAIM_SQL = """
    UPDATE platform.runs SET status = 'running', claimed_by = %(w)s, started_at = now(), heartbeat_at = now()
     WHERE id = (SELECT id FROM platform.runs WHERE status = 'queued' ORDER BY created_at
                 FOR UPDATE SKIP LOCKED LIMIT 1)
    RETURNING id
"""


class Worker:
    def __init__(self, connect: Callable[[], psycopg.Connection], state_dir: Path | None = None,
                 runner_factory: Callable[[psycopg.Connection], Any] | None = None, name: str = "worker"):
        self._connect = connect
        self._state = state_dir
        self._runner_factory = runner_factory
        self._conn: psycopg.Connection | None = None
        self.name = name
        self.running = True

    def _db(self) -> psycopg.Connection:
        if self._conn is None or self._conn.closed:
            self._conn = self._connect()
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()

    def stop(self, *_: Any) -> None:
        self.running = False

    def _beat(self) -> None:
        if self._state is not None:
            (self._state / "alive").touch()  # lo mira el healthcheck del contenedor

    def reconcile(self) -> tuple[int, int]:
        conn = self._db()
        row = conn.execute(RECONCILE_SQL).fetchone()
        conn.commit()
        if row[0] or row[1]:
            log.warning("runs_reconciled", extra={"worker_lost": row[0], "lost_in_queue": row[1]})
        return row[0], row[1]

    def claim(self) -> uuid.UUID | None:
        conn = self._db()
        row = conn.execute(CLAIM_SQL, {"w": self.name}).fetchone()
        conn.commit()
        return row[0] if row else None

    def tick(self) -> int:
        """Una vuelta del bucle. Devuelve cuántas ejecuciones atendió (0 o 1)."""
        self.reconcile()
        self._beat()
        run_id = self.claim() if self._runner_factory is not None else None
        if run_id is None:
            return 0
        log.info("run_started", extra={"run_id": str(run_id)})
        self._runner_factory(self._db()).execute(run_id)
        self._beat()
        return 1


def main() -> None:  # pragma: no cover - bucle del servicio; la lógica se prueba en Worker y Runner
    from .engine.modules import MODULES
    from .engine.runner import Runner
    from .engine.settings import EngineSettings
    from .logging_setup import setup_logging

    setup_logging()
    settings = EngineSettings.from_env()
    poll = float(os.environ.get("WORKER_POLL_SECONDS", "2"))
    conninfo = {"host": settings.db_host, "port": settings.db_port, "dbname": settings.db_name,
                "user": settings.db_user, "password": settings.db_password,
                "application_name": "kotaro-platform-worker", "connect_timeout": 5}
    worker = Worker(lambda: psycopg.connect(**conninfo), Path(os.environ.get("WORKER_STATE_DIR", "/state")),
                    lambda conn: Runner(conn, settings, MODULES), settings.worker_name)
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    log.info("worker_started", extra={"lab_mode": settings.lab_mode})
    while worker.running:
        try:
            if not worker.tick():
                time.sleep(poll)
        except psycopg.Error as exc:
            log.warning("worker_retry", extra={"error": type(exc).__name__})
            worker.close()
            time.sleep(poll)
    worker.close()
    log.info("worker_stopped")


if __name__ == "__main__":  # pragma: no cover
    main()
