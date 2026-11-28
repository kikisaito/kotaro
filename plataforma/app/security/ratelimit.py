"""Rate limiting (copia de hardened/, ADR-015; API4 y fuerza bruta).

- Global: GLOBAL_RATE_LIMIT (100/min) por usuario si trae un token válido, o
  por IP si no.
- Login: LOGIN_RATE_LIMIT (5/min) por IP **y**, por separado, por username.
  El límite por username sigue frenando al atacante aunque cambie de IP, y
  aplica igual a usernames que no existen (el 429 no revela si la cuenta
  existe).
- Además, la BD bloquea la cuenta tras 5 fallos (1, 5 y 15 min): ver
  register_login_failure() en migrations/sql/0002_cuentas.sql.

Almacenamiento memory://: basta con un solo worker de Gunicorn (ver
gunicorn.conf.py). Con varios workers o réplicas haría falta Redis.

La IP es request.remote_addr, que ProxyFix toma de X-Forwarded-For. Nginx
sobrescribe esa cabecera con la IP real (Fase 3), así que no se puede
falsificar desde fuera.
"""

from __future__ import annotations

from flask import current_app, request
from flask_limiter import Limiter
from flask_limiter.wrappers import RequestLimit

from ..db import get_session
from .events import record_event
from .tokens import ACCESS, TokenError, decode


def _ip() -> str:
    return request.remote_addr or "unknown"


def user_or_ip() -> str:
    """Clave global: el usuario del token (sin ir a la BD) o la IP."""
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() == "bearer" and token:
        try:
            return f"user:{decode(token.strip(), ACCESS)['sub']}"
        except TokenError:
            pass
    return f"ip:{_ip()}"


def login_ip_key() -> str:
    return f"login-ip:{_ip()}"


def login_username_key() -> str:
    """Clave por username (en minúsculas, como citext)."""
    try:
        data = request.get_json(silent=True, cache=True)
    except Exception:  # body demasiado grande u otro error: lo maneja la vista
        data = None
    username = data.get("username") if isinstance(data, dict) else None
    if isinstance(username, str) and username:
        return f"login-user:{username.lower()[:64]}"
    return f"login-user-ip:{_ip()}"


def breach_detail(key: str) -> dict:
    """Qué límite saltó y, si es el del login por username, contra qué cuenta.

    La clave del limitador es como "LIMITER/login-user:bob/auth.login/5/1/minute".
    Antes solo se guardaba "LIMITER/login-user" y se perdía la cuenta atacada:
    en el simulacro de fuerza bruta distribuida (PB-2), 4 de 6 atacantes solo
    dejaron eventos rate_limited y no se podían asociar a la víctima.
    """
    scope, _, rest = key.partition(":")
    detail = {"scope": scope.removeprefix("LIMITER/")}
    if detail["scope"] == "login-user":
        detail["target"] = rest.split("/", 1)[0][:64]
    return detail


def _on_breach(limit: RequestLimit) -> None:
    session = get_session()
    record_event(session, "rate_limited", None, limit=str(limit.limit), **breach_detail(limit.key))
    session.commit()


limiter = Limiter(
    key_func=user_or_ip,
    default_limits=[lambda: current_app.extensions["kotaro.config"].global_rate_limit],
    storage_uri="memory://",
    strategy="fixed-window",
    headers_enabled=True,  # X-RateLimit-* y Retry-After
    on_breach=_on_breach,
)


def login_limit() -> str:
    return current_app.extensions["kotaro.config"].login_rate_limit
