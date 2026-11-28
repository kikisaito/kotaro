"""Registro y autenticación.

Paso 2.4: registro (cierra el mass assignment de API3).
Paso 2.5: login con JWT de vida corta (API2).
Paso 2.6: rotación y revocación de refresh tokens con detección de reuso.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from flask import Blueprint, jsonify
from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError

from ..db import get_session, inet, timestamptz
from ..errors import ApiError
from ..models import RefreshToken, User
from ..schemas import LoginIn, RefreshIn, RegisterIn
from ..security.events import client_ip, log_event, record_event, user_agent
from ..security.passwords import DUMMY_HASH, hash_password, verify_password
from ..security.ratelimit import limiter, login_ip_key, login_limit, login_username_key
from ..security.mfa import consume_code
from ..security.tokens import (
    AMR_OTP,
    AMR_PASSWORD,
    REFRESH,
    TokenError,
    decode,
    issue_access,
    issue_refresh,
    token_hash,
)
from ..validation import parse_json

bp = Blueprint("auth", __name__)

INVALID_CREDENTIALS = "Credenciales inválidas"
MFA_REQUIRED = "Se requiere el código del segundo factor (totp)"
MFA_INVALID = "Código del segundo factor inválido"


@bp.post("/users/v1/register")
def register():
    # extra="forbid": {"admin": true} o {"role": "admin"} -> 422.
    data = parse_json(RegisterIn)

    # INSERT explícito con exactamente las columnas que kotaro_app puede
    # escribir. El rol NO se asigna: lo pone la BD ('user' por defecto), y
    # kotaro_app ni siquiera tiene permiso de INSERT sobre la columna role.
    stmt = insert(User).values(
        username=data.username,
        email=str(data.email),
        password_hash=hash_password(data.password),
    )

    session = get_session()
    try:
        session.execute(stmt)
        session.commit()
    except IntegrityError:
        session.rollback()
        # Mismo mensaje si el username o el email ya existen (o difieren solo
        # en mayúsculas, por citext): no se dice cuál de los dos está ocupado.
        raise ApiError(409, "No se pudo completar el registro") from None

    # Mismos campos que VAmPI (contrato compartido de la colección de Newman).
    return jsonify(
        message="Successfully registered. Login to receive an auth token.",
        status="success",
    ), 200


def _store_refresh(session, user_id, issued) -> None:
    session.execute(
        insert(RefreshToken).values(
            id=issued.jti,
            user_id=user_id,
            family_id=issued.family_id,
            token_hash=issued.token_hash,
            expires_at=issued.expires_at,
            ip=client_ip(),
            user_agent=user_agent(),
        )
    )


def _locked_response(locked_until: datetime) -> ApiError:
    seconds = max(1, math.ceil((locked_until - datetime.now(timezone.utc)).total_seconds()))
    return ApiError(429, headers={"Retry-After": str(seconds)})


@bp.post("/users/v1/login")
@limiter.limit(login_limit, key_func=login_ip_key)
@limiter.limit(login_limit, key_func=login_username_key)
def login():
    data = parse_json(LoginIn)
    session = get_session()

    user = session.scalar(select(User).where(User.username == data.username))

    if user is None:
        # Verifica contra un hash falso: el tiempo de respuesta es el mismo
        # que con un usuario real y no revela qué usuarios existen.
        verify_password(DUMMY_HASH, data.password)
        record_event(session, "login_failed", None, reason="unknown_user")
        session.commit()
        raise ApiError(401, INVALID_CREDENTIALS)

    # Cuenta bloqueada: 429 incluso con la contraseña correcta (paso 2.12).
    # Mientras dure el bloqueo no se suman más fallos.
    if user.locked_until is not None and user.locked_until > datetime.now(timezone.utc):
        record_event(session, "login_locked", user.id, reason="attempt_while_locked")
        session.commit()
        raise _locked_response(user.locked_until)

    if not verify_password(user.password_hash, data.password):
        # Contador atómico y bloqueo progresivo en la BD (sin carreras).
        # La función inserta login_failed (y login_locked) en la bitácora.
        locked_until = session.scalar(
            select(func.kotaro.register_login_failure(user.id, inet(client_ip())))
        )
        session.commit()
        log_event("login_failed", user.id, reason="bad_password")
        if locked_until is not None:
            log_event("login_locked", user.id, locked_until=locked_until.isoformat())
        raise ApiError(401, INVALID_CREDENTIALS)

    # Segundo factor (MFA). La contraseña ya es correcta; si la cuenta tiene
    # TOTP activo, falta el código. Pedirlo revela que la contraseña acertó:
    # es inherente a cualquier login en dos pasos, y el código sigue
    # haciendo falta.
    amr = [AMR_PASSWORD]
    if user.mfa_enabled:
        if data.totp is None:
            raise ApiError(401, MFA_REQUIRED, extra={"mfa_required": True})
        if not consume_code(session, user, data.totp):
            # Un código incorrecto o repetido cuenta como login fallido: el
            # bloqueo progresivo impide adivinar los 10^6 códigos posibles.
            record_event(session, "mfa_failed", user.id, reason="bad_or_reused_code")
            session.scalar(select(func.kotaro.register_login_failure(user.id, inet(client_ip()))))
            session.commit()
            raise ApiError(401, MFA_INVALID, extra={"mfa_required": True})
        amr = [AMR_PASSWORD, AMR_OTP]

    session.execute(select(func.kotaro.register_login_success(user.id, inet(client_ip()))))

    # Cada login abre una familia nueva de refresh tokens.
    refresh = issue_refresh(user.id, amr=amr)
    _store_refresh(session, user.id, refresh)
    session.commit()
    log_event("login_success", user.id, amr=amr)

    return jsonify(
        auth_token=issue_access(user.id, user.role, amr),  # mismo nombre que VAmPI
        refresh_token=refresh.token,
        token_type="Bearer",
        message="Successfully logged in.",
        status="success",
    ), 200


@bp.post("/auth/refresh")
def refresh():
    data = parse_json(RefreshIn)
    session = get_session()

    try:
        claims = decode(data.refresh_token, REFRESH)
    except TokenError as exc:
        record_event(session, "token_invalid", None, reason=str(exc), kind="refresh")
        session.commit()
        raise ApiError(401) from None

    # Se conserva cómo se autenticó la sesión original (amr).
    new = issue_refresh(claims["sub"], claims["fam"], amr=claims["amr"])

    # Toda la lógica de rotación vive en la BD, en una sola transacción con
    # SELECT ... FOR UPDATE: dos peticiones simultáneas con el mismo token
    # nunca obtienen dos sucesores válidos.
    rotation = func.kotaro.rotate_refresh_token(
        claims["jti"],
        token_hash(data.refresh_token),  # la BD compara contra el hash guardado
        new.jti,
        new.token_hash,
        timestamptz(new.expires_at),
        inet(client_ip()),
        user_agent(),
    ).table_valued("result", "token_user_id", "token_family_id")
    row = session.execute(select(rotation)).one()

    # Se confirma SIEMPRE: en caso de reuso, la revocación de la familia y
    # el evento token_reuse deben quedar guardados aunque se responda 401.
    session.commit()

    if row.result != "ok":
        # La función ya guardó token_reuse / token_invalid en la bitácora.
        log_event(
            "token_reuse" if row.result == "reuse" else "token_invalid",
            row.token_user_id,
            reason=row.result,
            kind="refresh",
        )
        raise ApiError(401)

    user = session.get(User, row.token_user_id)
    if user is None:  # borrado entre medio
        raise ApiError(401)

    return jsonify(
        auth_token=issue_access(user.id, user.role, claims["amr"]),
        refresh_token=new.token,
        token_type="Bearer",
        status="success",
    ), 200


@bp.post("/auth/logout")
def logout():
    """Revoca la familia completa del refresh token (todas sus rotaciones)."""
    data = parse_json(RefreshIn)
    session = get_session()

    try:
        claims = decode(data.refresh_token, REFRESH)
    except TokenError:
        raise ApiError(401) from None

    # Solo si el token existe y su hash coincide: no basta con un JWT válido.
    known = session.scalar(
        select(RefreshToken.family_id).where(
            RefreshToken.id == claims["jti"],
            RefreshToken.token_hash == token_hash(data.refresh_token),
        )
    )
    if known is None:
        raise ApiError(401)

    session.execute(select(func.kotaro.revoke_token_family(known)))
    session.commit()
    log_event("tokens_revoked", claims["sub"], scope="family", reason="logout")
    return "", 204
