"""Decoradores de autorización (paso 2.7).

@require_auth   valida el access token y pone g.current_user, cargado de la BD.
@require_admin  además exige role == 'admin', leído de la BD y no del token.

Cargar el usuario en cada petición hace que un token deje de servir aunque no
haya expirado si el usuario se borró, perdió el rol de admin o cambió su
contraseña después de emitirse el token.

    401  sin token, token inválido o usuario inexistente
    403  token válido pero sin permisos
"""

from __future__ import annotations

from functools import wraps

from flask import g, request

from ..db import get_session
from ..errors import ApiError
from ..models import User
from .events import record_event
from .tokens import ACCESS, AMR_OTP, TokenError, decode


def _bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _reject(reason: str, user_id=None) -> ApiError:
    session = get_session()
    record_event(session, "token_invalid", user_id, reason=reason)
    session.commit()
    return ApiError(401)


def load_current_user() -> User:
    token = _bearer_token()
    if token is None:
        raise ApiError(401)

    try:
        claims = decode(token, ACCESS)
    except TokenError as exc:
        raise _reject(str(exc)) from None
    g.token_claims = claims

    user = get_session().get(User, claims["sub"])
    if user is None:
        raise _reject("user_not_found")

    # Tokens emitidos antes del último cambio de contraseña quedan inválidos.
    if int(claims["iat"]) < int(user.password_changed_at.timestamp()):
        raise _reject("issued_before_password_change", user.id)

    # Sesiones cortadas (reuso de refresh token o scripts/ir/revoke-user.sh):
    # se rechaza todo token emitido hasta ese instante. Con "<=" porque iat
    # tiene resolución de segundos: un token del mismo segundo que el corte
    # (por ejemplo, el del atacante justo antes del reuso) también cae.
    cutoff = user.sessions_valid_after
    if cutoff is not None and int(claims["iat"]) <= int(cutoff.timestamp()):
        raise _reject("sessions_revoked", user.id)

    return user


def is_admin_session(user: User) -> bool:
    """Admin con MFA activo y sesión iniciada con el segundo factor."""
    return (user.role == "admin" and user.mfa_enabled
            and AMR_OTP in g.get("token_claims", {}).get("amr", []))


def require_auth(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.current_user = load_current_user()
        return view(*args, **kwargs)

    return wrapper


def require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = load_current_user()
        g.current_user = user
        if user.role != "admin":
            session = get_session()
            record_event(session, "access_denied", user.id, reason="admin_required")
            session.commit()
            raise ApiError(403)
        # Un admin debe tener el MFA activo (lo exige también la BD) y haber
        # iniciado ESTA sesión con el segundo factor (amr incluye "otp").
        # Una contraseña robada de admin no basta. ISO 27002 8.2 y 8.5.
        if not is_admin_session(user):
            session = get_session()
            record_event(session, "access_denied", user.id, reason="admin_mfa_required")
            session.commit()
            raise ApiError(403, "Los administradores deben iniciar sesión con el segundo factor (MFA)",
                           extra={"mfa_required": True})
        return view(*args, **kwargs)

    return wrapper
