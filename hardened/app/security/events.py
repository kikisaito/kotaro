"""Eventos de seguridad: log JSON a stdout + bitácora en la BD (paso 2.14).

Dos funciones:

- record_event(): registra en stdout Y agrega la fila a security_events en
  la transacción actual (se guarda con el commit del llamador).
- log_event(): solo stdout. Para eventos que ya inserta una función o un
  trigger de la BD (register_login_failure, rotate_refresh_token, el trigger
  de cambio de contraseña...), así no quedan duplicados en la bitácora.

Eventos que emite la API: login_failed, login_locked, login_success,
access_denied, token_invalid, token_reuse, tokens_revoked, rate_limited,
password_changed y user_deleted.

Nunca se registran contraseñas, tokens completos ni el body del login: los
campos con nombres sensibles se descartan aunque alguien los pase.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from flask import g, has_request_context, request
from sqlalchemy import insert
from sqlalchemy.orm import Session

from ..models import SecurityEvent

log = logging.getLogger("kotaro.security")

_SENSITIVE = ("password", "token", "secret", "authorization", "cookie", "hash")


def client_ip() -> str | None:
    # Con ProxyFix (paso 2.12), remote_addr es la IP real que envía Nginx.
    return request.remote_addr if has_request_context() else None


def user_agent() -> str | None:
    if not has_request_context():
        return None
    ua = request.headers.get("User-Agent")
    return ua[:256] if ua else None


def _clean(detail: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for key, value in detail.items():
        if any(s in key.lower() for s in _SENSITIVE):
            continue
        if isinstance(value, uuid.UUID):
            value = str(value)
        elif isinstance(value, str):
            value = value[:200]
        out[key] = value
    return out


def log_event(event_type: str, user_id: uuid.UUID | None = None, **detail: Any) -> None:
    """Solo log a stdout (JSON)."""
    log.warning(
        "security_event",
        extra={
            "event_type": event_type,
            "user_id": str(user_id) if user_id else None,
            "ip": client_ip(),
            "method": request.method if has_request_context() else None,
            "path": request.path if has_request_context() else None,
            "request_id": g.get("request_id") if has_request_context() else None,
            "detail": _clean(detail),
        },
    )


def record_event(
    session: Session,
    event_type: str,
    user_id: uuid.UUID | None = None,
    **detail: Any,
) -> None:
    """Log a stdout y fila en security_events (se guarda con el commit)."""
    log_event(event_type, user_id, **detail)
    session.execute(
        insert(SecurityEvent).values(
            event_type=event_type,
            user_id=user_id,
            ip=client_ip(),
            path=request.path[:256] if has_request_context() else None,
            detail=_clean(detail),
        )
    )
