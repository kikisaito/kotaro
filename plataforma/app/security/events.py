"""Eventos de seguridad: log JSON a stdout + bitácora en la BD.

Igual que el laboratorio (hardened/app/security/events.py), más dos campos
de la plataforma: el proyecto afectado y el HMAC del host.

- record_event(): log a stdout Y fila en platform.security_events, dentro de
  la transacción actual (se guarda con el commit del llamador).
- log_event(): solo stdout, para eventos que ya inserta una función o un
  trigger de la BD (register_login_failure, rotate_refresh_token...).
- host_hmac(): HMAC-SHA256 del host con AUDIT_HMAC_KEY. La bitácora guarda
  esto en lugar del host: permite buscar "todo lo que pasó contra X" sin que
  el host aparezca en claro (ADR-015 de hindama).

Nunca se registran contraseñas, tokens completos ni credenciales: los campos
con nombres sensibles se descartan aunque alguien los pase.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import uuid
from typing import Any

from flask import current_app, g, has_request_context, request
from sqlalchemy import insert
from sqlalchemy.orm import Session

from ..models import SecurityEvent

log = logging.getLogger("kotaro.security")

_SENSITIVE = ("password", "token", "secret", "authorization", "cookie", "hash", "credential", "justification")


def client_ip() -> str | None:
    # Con ProxyFix, remote_addr es la IP real que envía Nginx.
    return request.remote_addr if has_request_context() else None


def user_agent() -> str | None:
    if not has_request_context():
        return None
    ua = request.headers.get("User-Agent")
    return ua[:256] if ua else None


def host_hmac(host: str, key: bytes | None = None) -> bytes:
    key = key if key is not None else current_app.extensions["kotaro.config"].audit_hmac_key
    return hmac.new(key, host.lower().encode("utf-8"), hashlib.sha256).digest()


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


def log_event(event_type: str, user_id: uuid.UUID | None = None, *, project_id: uuid.UUID | None = None,
              **detail: Any) -> None:
    """Solo log a stdout (JSON)."""
    log.warning(
        "security_event",
        extra={
            "event_type": event_type,
            "user_id": str(user_id) if user_id else None,
            "project_id": str(project_id) if project_id else None,
            "ip": client_ip(),
            "method": request.method if has_request_context() else None,
            "path": request.path if has_request_context() else None,
            "request_id": g.get("request_id") if has_request_context() else None,
            "detail": _clean(detail),
        },
    )


def record_event(session: Session, event_type: str, user_id: uuid.UUID | None = None, *,
                 project_id: uuid.UUID | None = None, host: str | None = None, **detail: Any) -> None:
    """Log a stdout y fila en la bitácora (se guarda con el commit)."""
    log_event(event_type, user_id, project_id=project_id, **detail)
    session.execute(
        insert(SecurityEvent).values(
            event_type=event_type,
            user_id=user_id,
            project_id=project_id,
            ip=client_ip(),
            path=request.path[:256] if has_request_context() else None,
            host_hmac=host_hmac(host) if host else None,
            detail=_clean(detail),
        )
    )
