"""Worker del motor de auditoría (ADR-017).

    python -m app.worker        # servicio "platform-worker" de docker-compose

Fase 0: el proceso, su conexión como platform_worker, el latido y la parada
limpia. Desde la fase 6 toma ejecuciones de la cola (la tabla runs, con
SELECT ... FOR UPDATE SKIP LOCKED) y corre los módulos.

Corre aparte de la API: una ejecución dura minutos y no puede bloquear a
Gunicorn ni morir con cada reinicio de la API.
"""

from __future__ import annotations

import logging
import os
import signal
import time
from pathlib import Path
from typing import Any, Callable

import psycopg

log = logging.getLogger("kotaro.worker")


class Worker:
    def __init__(self, connect: Callable[[], psycopg.Connection], state_dir: Path | None = None):
        self._connect = connect
        self._state = state_dir
        self._conn: psycopg.Connection | None = None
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

    def tick(self) -> int:
        """Una vuelta del bucle. Devuelve cuántas ejecuciones atendió.

        Fase 0: comprueba la BD y marca el latido. Fase 6: tomar ejecuciones.
        """
        conn = self._db()
        conn.execute("SELECT 1")
        conn.rollback()
        if self._state is not None:
            (self._state / "alive").touch()  # lo mira el healthcheck del contenedor
        return 0


def main() -> None:  # pragma: no cover - bucle del servicio; la lógica se prueba en Worker
    from .logging_setup import setup_logging

    setup_logging()
    env = os.environ
    poll = float(env.get("WORKER_POLL_SECONDS", "2"))
    conninfo = {
        "host": env.get("DB_HOST", "platform-db"), "port": int(env.get("DB_PORT", "5432")),
        "dbname": env["DB_NAME"], "user": env.get("DB_USER", "platform_worker"),
        "password": env["DB_PASSWORD"], "application_name": "kotaro-platform-worker",
        "connect_timeout": 5,
    }
    worker = Worker(lambda: psycopg.connect(**conninfo), Path(env.get("WORKER_STATE_DIR", "/state")))
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    log.info("worker_started")
    while worker.running:
        try:
            worker.tick()
        except psycopg.Error as exc:
            log.warning("worker_retry", extra={"error": type(exc).__name__})
            worker.close()
        time.sleep(poll)
    worker.close()
    log.info("worker_stopped")


if __name__ == "__main__":  # pragma: no cover
    main()
