"""Segundo factor (TOTP): alta, activación y baja (copia de hardened/, ADR-015; ISO 27002 8.5).

Flujo:
  1. POST /mfa/setup     -> devuelve el secreto y la URI otpauth:// para el QR.
                            Queda pendiente (cifrado) hasta confirmarlo.
  2. POST /mfa/activate  -> {"code"}: confirma que la app genera códigos
                            válidos. Activa el MFA y cierra todas las sesiones
                            (no usaron el segundo factor).
  3. POST /mfa/disable   -> {"code", "current_password"}: solo usuarios
                            normales. Un admin no puede desactivarlo (también
                            lo impide un trigger de la BD).

Un código incorrecto cuenta como login fallido (bloqueo progresivo), y
mientras la cuenta está bloqueada no se aceptan códigos.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify
from sqlalchemy import func, select, update

from ..db import get_session, inet
from ..errors import ApiError
from ..models import User
from ..schemas import MfaCodeIn, MfaDisableIn
from ..security import totp
from ..security.crypto import DecryptionError, decrypt, encrypt
from ..security.decorators import require_auth
from ..security.events import client_ip, log_event, record_event
from ..security.mfa import PURPOSE_ACTIVE, PURPOSE_PENDING, consume_code
from ..security.passwords import verify_password
from ..security.ratelimit import limiter, login_limit, user_or_ip
from ..validation import parse_json

bp = Blueprint("mfa", __name__)


def _refuse_if_locked(user: User) -> None:
    if user.locked_until is not None and user.locked_until > datetime.now(timezone.utc):
        seconds = max(1, math.ceil((user.locked_until - datetime.now(timezone.utc)).total_seconds()))
        raise ApiError(429, code="account_locked", headers={"Retry-After": str(seconds)})


def _failed_attempt(session, user: User, reason: str) -> ApiError:
    record_event(session, "mfa_failed", user.id, reason=reason)
    session.scalar(select(func.platform.register_login_failure(user.id, inet(client_ip()))))
    session.commit()
    return ApiError(403, "Código o contraseña incorrectos", code="mfa_invalid")


@bp.post("/mfa/setup")
@require_auth
def setup():
    user = g.current_user
    if user.mfa_enabled:
        raise ApiError(409, "El segundo factor ya está activo", code="mfa_already_enabled")

    secret = totp.new_secret()
    session = get_session()
    session.execute(
        update(User).where(User.id == user.id)
        .values(totp_pending=encrypt(secret, purpose=PURPOSE_PENDING, row_id=user.id))
    )
    session.commit()
    # El secreto se muestra UNA vez, para escanearlo o copiarlo en la app de
    # autenticación. Cache-Control: no-store (cabeceras de seguridad).
    return jsonify(
        secret=secret,
        otpauth_uri=totp.provisioning_uri(secret, user.username),
        message="Agrega el secreto a tu app de autenticación y confirma con /mfa/activate.",
    ), 200


@bp.post("/mfa/activate")
@require_auth
@limiter.limit(login_limit, key_func=user_or_ip)
def activate():
    data = parse_json(MfaCodeIn)
    user = g.current_user
    if user.mfa_enabled:
        raise ApiError(409, "El segundo factor ya está activo", code="mfa_already_enabled")
    if user.totp_pending is None:
        raise ApiError(409, "Primero genera el secreto con /mfa/setup", code="mfa_setup_required")
    _refuse_if_locked(user)

    session = get_session()
    try:
        secret = decrypt(user.totp_pending, purpose=PURPOSE_PENDING, row_id=user.id)
    except DecryptionError:
        raise ApiError(409, "El secreto pendiente no es válido; genera uno nuevo con /mfa/setup",
                       code="mfa_setup_required") from None

    step = totp.verify(secret, data.code)
    if step is None:
        raise _failed_attempt(session, user, "activation_bad_code")

    session.execute(
        update(User).where(User.id == user.id).values(
            totp_secret=encrypt(secret, purpose=PURPOSE_ACTIVE, row_id=user.id),
            totp_pending=None,
            mfa_enabled_at=func.now(),
            totp_last_step=step,
            sessions_valid_after=func.now(),  # también los access tokens sin segundo factor
        )
    )
    # Las sesiones abiertas no usaron el segundo factor: se cierran todas.
    session.execute(select(func.platform.revoke_user_tokens(user.id)))
    record_event(session, "mfa_enabled", user.id)
    session.commit()
    return jsonify(
        status="success",
        message="Segundo factor activado. Inicia sesión de nuevo con tu código.",
    ), 200


@bp.post("/mfa/disable")
@require_auth
@limiter.limit(login_limit, key_func=user_or_ip)
def disable():
    data = parse_json(MfaDisableIn)
    user = g.current_user
    if not user.mfa_enabled:
        raise ApiError(409, "El segundo factor no está activo", code="mfa_not_enabled")
    if user.role == "admin":
        raise ApiError(403, "Un administrador no puede desactivar el segundo factor", code="admin_requires_mfa")
    _refuse_if_locked(user)

    session = get_session()
    if not verify_password(user.password_hash, data.current_password):
        raise _failed_attempt(session, user, "disable_bad_password")
    if not consume_code(session, user, data.code):
        raise _failed_attempt(session, user, "disable_bad_code")

    session.execute(
        update(User).where(User.id == user.id).values(
            totp_secret=None, totp_pending=None, mfa_enabled_at=None, totp_last_step=0,
            sessions_valid_after=func.now())
    )
    session.execute(select(func.platform.revoke_user_tokens(user.id)))
    record_event(session, "mfa_disabled", user.id)
    session.commit()
    log_event("mfa_disabled", user.id)
    return jsonify(status="success", message="Segundo factor desactivado."), 200
