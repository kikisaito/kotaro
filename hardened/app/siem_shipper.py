"""Shipper de la bitácora al SIEM (prioridad 7; ISO 27002 8.15 y 8.16).

    python -m app.siem_shipper        # servicio "siem-shipper" de docker-compose

Lee kotaro.security_events como kotaro_siem (solo lectura) y envía cada
evento, enriquecido con la cuenta y su rol, al colector (Vector), que lo
guarda en Loki. Desde ahí las reglas de alerta lo evalúan en tiempo real.

Por qué la bitácora y no solo los logs de la API: algunos eventos los genera
la propia BD (reuso de token dentro de rotate_refresh_token, la contención de
scripts/ir/, las purgas), y la bitácora es la fuente de verdad.

Además vigila la integridad de la bitácora (riesgo R4 de docs/amenazas.md):

- Que los triggers de solo inserción sigan existiendo y activos.
- Que los últimos eventos enviados sigan en la BD y sin cambios (se compara
  un resumen de cada fila). Un evento de menos de 180 días no puede faltar:
  la purga nunca lo alcanza.
- Que la bitácora no "retroceda" (el id máximo, menor que el ya enviado).

Si algo falla emite un evento integrity_alert (alerta crítica en el SIEM).
Cada 30 s emite un heartbeat: si deja de llegar, salta la alerta de SIEM sin
datos. El cursor (último id enviado) se guarda en disco: tras un reinicio
sigue donde estaba, sin perder ni duplicar eventos.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import time
import urllib.request
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import psycopg
from psycopg.rows import dict_row

log = logging.getLogger("kotaro.siem")

BATCH = 500
HEARTBEAT_SECONDS = 30
INTEGRITY_SECONDS = 15
REMEMBER = 20_000                 # eventos recientes cuya integridad se vigila
REMEMBER_MAX_AGE = timedelta(days=170)  # nunca cerca del mínimo de purga (180)
TRIGGERS = ("security_events_no_update_delete", "security_events_no_truncate")

# Resumen de una fila: todo menos user_id, que legítimamente pasa a NULL al
# borrar un usuario (ON DELETE SET NULL).
_DIGEST = ("md5(concat_ws('|', e.event_type, host(e.ip), e.path, e.detail::text, "
           "to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US')))")

FETCH_SQL = f"""
    SELECT e.id, e.event_type::text AS event_type, e.created_at, host(e.ip) AS ip, e.path,
           e.detail, e.user_id::text AS user_id,
           coalesce(u.username::text, e.detail->>'target') AS target,
           u.role::text AS role, {_DIGEST} AS digest
      FROM kotaro.security_events e
      LEFT JOIN kotaro.users u
        ON u.id = e.user_id
        OR (e.user_id IS NULL AND u.username = e.detail->>'target')
     WHERE e.id > %(cursor)s
     ORDER BY e.id
     LIMIT %(limit)s
"""

VERIFY_SQL = f"""
    SELECT e.id, {_DIGEST} AS digest
      FROM kotaro.security_events e
     WHERE e.id = ANY(%(ids)s)
"""

TRIGGERS_SQL = """
    SELECT tgname FROM pg_trigger
     WHERE tgrelid = 'kotaro.security_events'::regclass
       AND NOT tgisinternal AND tgenabled IN ('O', 'A')
"""


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def to_record(row: dict[str, Any]) -> dict[str, Any]:
    """Fila de la bitácora -> evento para el SIEM (solo los campos útiles)."""
    return {
        "source": "bitacora",
        "time": _iso(row["created_at"]),
        "id": row["id"],
        "event_type": row["event_type"],
        "ip": row["ip"],
        "path": row["path"],
        "user_id": row["user_id"],
        "target": row["target"],
        "role": row["role"],
        "detail": row["detail"] or {},
    }


def http_sender(url: str, timeout: float = 5.0) -> Callable[[list[dict]], None]:
    """Envía los eventos a Vector como JSON delimitado por líneas."""
    if not url.startswith(("http://", "https://")):
        raise ValueError("SIEM_COLLECTOR_URL debe ser http(s)")

    def send(records: list[dict]) -> None:
        body = "\n".join(json.dumps(r, ensure_ascii=False, default=str) for r in records).encode()
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/x-ndjson"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - URL fija de config
            if resp.status >= 300:
                raise OSError(f"colector respondió {resp.status}")

    return send


class Shipper:
    def __init__(self, connect: Callable[[], psycopg.Connection], send: Callable[[list[dict]], None],
                 state_file: Path | None = None, clock: Callable[[], float] = time.monotonic):
        self._connect = connect
        self._send = send
        self._state = state_file
        self._clock = clock
        self._conn: psycopg.Connection | None = None
        self.cursor = self._load_cursor()
        # (id, digest, created_at) de los últimos eventos enviados.
        self._recent: deque[tuple[int, str, datetime]] = deque(maxlen=REMEMBER)
        self._last_heartbeat = float("-inf")
        self._last_integrity = float("-inf")

    # --- estado -------------------------------------------------------------
    def _load_cursor(self) -> int:
        try:
            return max(0, int(self._state.read_text().strip())) if self._state else 0
        except (OSError, ValueError):
            return 0

    def _save_cursor(self) -> None:
        if self._state:
            tmp = self._state.with_suffix(".tmp")
            tmp.write_text(str(self.cursor))
            tmp.replace(self._state)

    def _db(self) -> psycopg.Connection:
        if self._conn is None or self._conn.closed:
            self._conn = self._connect()
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()

    # --- envío --------------------------------------------------------------
    def ship_batch(self) -> int:
        """Envía hasta BATCH eventos nuevos. El cursor solo avanza si el envío fue bien."""
        with self._db().cursor(row_factory=dict_row) as cur:
            cur.execute(FETCH_SQL, {"cursor": self.cursor, "limit": BATCH})
            rows = cur.fetchall()
        self._db().rollback()  # transacción de solo lectura; no dejarla abierta
        if not rows:
            return 0
        self._send([to_record(r) for r in rows])
        self.cursor = rows[-1]["id"]
        self._save_cursor()
        self._recent.extend((r["id"], r["digest"], r["created_at"]) for r in rows)
        return len(rows)

    # --- integridad -----------------------------------------------------------
    def integrity_problems(self) -> list[dict[str, Any]]:
        problems: list[dict[str, Any]] = []
        conn = self._db()
        with conn.cursor() as cur:
            cur.execute(TRIGGERS_SQL)
            active = {r[0] for r in cur.fetchall()}
            missing = sorted(set(TRIGGERS) - active)
            if missing:
                problems.append({"reason": "triggers_disabled", "triggers": missing})

            cur.execute("SELECT coalesce(max(id), 0) FROM kotaro.security_events")
            max_id = cur.fetchone()[0]
            if max_id < self.cursor:
                problems.append({"reason": "log_rewound", "max_id": max_id, "cursor": self.cursor})

            cutoff = datetime.now(timezone.utc) - REMEMBER_MAX_AGE
            while self._recent and self._recent[0][2] < cutoff:
                self._recent.popleft()
            if self._recent:
                expected = {i: d for i, d, _ in self._recent}
                cur.execute(VERIFY_SQL, {"ids": list(expected)})
                actual = dict(cur.fetchall())
                deleted = sorted(i for i in expected if i not in actual)
                modified = sorted(i for i, d in actual.items() if d != expected[i])
                if deleted:
                    problems.append({"reason": "events_deleted", "count": len(deleted), "ids": deleted[:20]})
                if modified:
                    problems.append({"reason": "events_modified", "count": len(modified), "ids": modified[:20]})
                if deleted or modified:
                    # Se avisa una vez por evento; el resto se sigue vigilando.
                    bad = set(deleted) | set(modified)
                    self._recent = deque((t for t in self._recent if t[0] not in bad), maxlen=REMEMBER)
        conn.rollback()
        return problems

    def _siem_event(self, event_type: str, **detail: Any) -> dict[str, Any]:
        return {"source": "siem", "time": _iso(datetime.now(timezone.utc)), "event_type": event_type,
                "detail": detail}

    # --- ciclo ------------------------------------------------------------------
    def tick(self) -> int:
        """Una vuelta: envía lo nuevo, vigila la integridad y emite el heartbeat."""
        shipped = 0
        while True:
            n = self.ship_batch()
            shipped += n
            if n < BATCH:
                break

        now = self._clock()
        if now - self._last_integrity >= INTEGRITY_SECONDS:
            self._last_integrity = now
            problems = self.integrity_problems()
            for p in problems:
                log.error("siem_integrity_alert", extra={"detail": p})
            if problems:
                self._send([self._siem_event("integrity_alert", **p) for p in problems])

        if now - self._last_heartbeat >= HEARTBEAT_SECONDS:
            self._last_heartbeat = now
            self._send([self._siem_event("heartbeat", cursor=self.cursor, watched=len(self._recent))])
        return shipped


def main() -> None:  # pragma: no cover - bucle del servicio; la lógica se prueba en Shipper
    from .logging_setup import setup_logging

    setup_logging()
    env = os.environ
    poll = float(env.get("SIEM_POLL_SECONDS", "2"))
    state_dir = Path(env.get("SIEM_STATE_DIR", "/state"))
    conninfo = {
        "host": env.get("DB_HOST", "db"), "port": int(env.get("DB_PORT", "5432")),
        "dbname": env["DB_NAME"], "user": env.get("DB_USER", "kotaro_siem"),
        "password": env["DB_PASSWORD"], "application_name": "kotaro-siem-shipper",
        "connect_timeout": 5,
    }
    shipper = Shipper(lambda: psycopg.connect(**conninfo), http_sender(env["SIEM_COLLECTOR_URL"]),
                      state_dir / "cursor")
    running = True

    def stop(*_: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("siem_shipper_started", extra={"cursor": shipper.cursor})
    while running:
        try:
            n = shipper.tick()
            (state_dir / "alive").touch()  # lo mira el healthcheck del contenedor
            if n:
                log.info("siem_shipped", extra={"count": n, "cursor": shipper.cursor})
        except (psycopg.Error, OSError) as exc:
            # BD o colector caídos: se reintenta sin avanzar el cursor.
            log.warning("siem_shipper_retry", extra={"error": type(exc).__name__})
            shipper.close()
        time.sleep(poll)
    shipper.close()


if __name__ == "__main__":  # pragma: no cover
    main()
