"""Logs estructurados en JSON a stdout (copia de hardened/app/logging_setup.py, ADR-015).

Cada línea es un objeto JSON con timestamp, nivel, logger, mensaje y, dentro
de una petición, el request_id. Docker recoge stdout; desde ahí se puede
enviar a cualquier agregador sin parsear texto libre.

Nunca se registran contraseñas, tokens completos ni el body crudo del login:
los eventos de seguridad solo llevan motivos y ids (ver security/events.py).
"""

from __future__ import annotations

import logging
import sys

from flask import g, has_request_context
from pythonjsonlogger.json import JsonFormatter

_CONFIGURED = False


class RequestIdFilter(logging.Filter):
    """Agrega el request_id de la petición actual a cada registro."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "request_id", None):
            record.request_id = g.get("request_id") if has_request_context() else None
        return True


def json_formatter() -> JsonFormatter:
    return JsonFormatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s",
        rename_fields={"asctime": "time", "levelname": "level", "name": "logger"},
        datefmt="%Y-%m-%dT%H:%M:%S%z",
        json_ensure_ascii=False,
    )


def setup_logging(level: int = logging.INFO) -> None:
    """Configura el logger raíz con salida JSON. Es idempotente."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(json_formatter())
    handler.addFilter(RequestIdFilter())

    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # SQLAlchemy y urllib3 solo con advertencias: sus logs INFO pueden
    # incluir parámetros de las consultas.
    logging.getLogger("sqlalchemy").setLevel(logging.WARNING)
    _CONFIGURED = True
