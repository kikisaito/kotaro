"""Registro de eventos de seguridad en la bitácora (base del paso 2.14).

Inserta en kotaro.security_events con insert() sin RETURNING: kotaro_app
puede escribir la bitácora pero no leerla.

Nunca se registran contraseñas, tokens completos ni el body del login.
"""

from __future__ import annotations

import uuid
from typing import Any

from flask import has_request_context, request
from sqlalchemy import insert
from sqlalchemy.orm import Session

from ..models import SecurityEvent


def client_ip() -> str | None:
    # ProxyFix (paso 2.12) hará que remote_addr sea la IP real del cliente.
    return request.remote_addr if has_request_context() else None


def user_agent() -> str | None:
    if not has_request_context():
        return None
    ua = request.headers.get("User-Agent")
    return ua[:256] if ua else None


def record_event(
    session: Session,
    event_type: str,
    user_id: uuid.UUID | None = None,
    **detail: Any,
) -> None:
    """Agrega el evento a la transacción actual (se guarda con el commit)."""
    session.execute(
        insert(SecurityEvent).values(
            event_type=event_type,
            user_id=user_id,
            ip=client_ip(),
            path=request.path[:256] if has_request_context() else None,
            detail={k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in detail.items()},
        )
    )
