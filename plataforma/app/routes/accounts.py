"""Cuentas de la plataforma: registro, sesión, perfil, términos y baja.

Reutiliza la autenticación del laboratorio (hardened/app/routes/auth.py y
users.py): argon2id, JWT de 15 min, refresh rotatorio con contención
automática del reuso, bloqueo progresivo y MFA. Cambia el contrato: aquí no
hay que imitar a VAmPI.

    POST   /auth/register      201  cuenta nueva (rol analyst, lo pone la BD)
    POST   /auth/login         200  par de tokens; 401 con mfa_required si falta el código
    POST   /auth/refresh       200  par nuevo (rotación); 401 si es un reuso
    POST   /auth/logout        204  revoca la sesión (la familia del refresh)
    GET    /me                 200  perfil y estado de los términos
    PATCH  /me                 200  cambia el email
    PUT    /me/password        204  cambia la contraseña (revoca todas las sesiones)
    POST   /me/terms           200  acepta la versión vigente de los términos de uso
    DELETE /me                 204  baja: borra la cuenta y todos sus proyectos
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError, InternalError, ProgrammingError

from ..db import get_session, inet, timestamptz
from ..errors import ApiError
from ..models import DailyMetric, RefreshToken, Run, User
from ..schemas import (DeleteAccountIn, EmailIn, LoginIn, PasswordChangeIn, RefreshIn, RegisterIn, TermsIn,
                       TokensOut, UserOut)
from ..security.decorators import require_auth
from ..security.events import client_ip, log_event, record_event, user_agent
from ..security.mfa import consume_code
from ..security.passwords import DUMMY_HASH, hash_password, verify_password
from ..security.ratelimit import limiter, login_ip_key, login_limit, login_username_key, user_or_ip
from ..security.tokens import AMR_OTP, AMR_PASSWORD, REFRESH, TokenError, decode, issue_access, issue_refresh, token_hash
from ..validation import parse_json

bp = Blueprint("accounts", __name__)

INVALID_CREDENTIALS = "Credenciales inválidas"


def _config():
    return current_app.extensions["kotaro.config"]


def _bump_metric(session, metric: str) -> None:
    """Contador anónimo del día (panel del administrador): sin usuario ni proyecto."""
    stmt = pg_insert(DailyMetric).values(date=func.current_date(), metric=metric, value=1)
    session.execute(stmt.on_conflict_do_update(index_elements=["date", "metric"],
                                               set_={"value": DailyMetric.value + 1}))


def _tokens(user: User, amr: list[str], refresh) -> dict:
    return TokensOut(access_token=issue_access(user.id, user.role, amr), refresh_token=refresh.token,
                     expires_in=_config().jwt_access_minutes * 60).model_dump()


def _store_refresh(session, user_id, issued) -> None:
    session.execute(insert(RefreshToken).values(
        id=issued.jti, user_id=user_id, family_id=issued.family_id, token_hash=issued.token_hash,
        expires_at=issued.expires_at, ip=client_ip(), user_agent=user_agent()))


def _locked(locked_until: datetime) -> ApiError:
    seconds = max(1, math.ceil((locked_until - datetime.now(timezone.utc)).total_seconds()))
    return ApiError(429, code="account_locked", headers={"Retry-After": str(seconds)})


def _is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.now(timezone.utc)


def _bad_password(session, user: User, reason: str) -> ApiError:
    """Contraseña actual incorrecta en una operación sensible: cuenta como fallo de login."""
    record_event(session, "access_denied", user.id, reason=reason)
    session.scalar(select(func.platform.register_login_failure(user.id, inet(client_ip()))))
    session.commit()
    return ApiError(403, "La contraseña actual no es correcta", code="wrong_password")


# --- Sesión ------------------------------------------------------------------------

@bp.post("/auth/register")
@limiter.limit(login_limit, key_func=login_ip_key)
def register():
    data = parse_json(RegisterIn)
    session = get_session()
    try:
        # Solo las columnas que platform_app puede escribir: el rol lo pone la BD.
        user_id = session.execute(insert(User).values(
            username=data.username, email=str(data.email), password_hash=hash_password(data.password),
        ).returning(User.id)).scalar_one()
        _bump_metric(session, "new_users")
        session.commit()
    except IntegrityError:
        session.rollback()
        # Mismo mensaje si el username o el email ya existen: no se dice cuál.
        raise ApiError(409, "No se pudo completar el registro", code="registration_failed") from None
    user = session.get(User, user_id)
    return jsonify(UserOut.of(user, _config().terms_version).model_dump(mode="json")), 201


@bp.post("/auth/login")
@limiter.limit(login_limit, key_func=login_ip_key)
@limiter.limit(login_limit, key_func=login_username_key)
def login():
    data = parse_json(LoginIn)
    session = get_session()
    user = session.scalar(select(User).where(User.username == data.username))

    if user is None:
        verify_password(DUMMY_HASH, data.password)  # mismo tiempo: no revela qué usuarios existen
        record_event(session, "login_failed", None, reason="unknown_user")
        session.commit()
        raise ApiError(401, INVALID_CREDENTIALS, code="invalid_credentials")

    if _is_locked(user):
        record_event(session, "login_locked", user.id, reason="attempt_while_locked")
        session.commit()
        raise _locked(user.locked_until)

    if not verify_password(user.password_hash, data.password):
        locked_until = session.scalar(select(func.platform.register_login_failure(user.id, inet(client_ip()))))
        session.commit()
        log_event("login_failed", user.id, reason="bad_password")
        raise ApiError(401, INVALID_CREDENTIALS, code="invalid_credentials")

    amr = [AMR_PASSWORD]
    if user.mfa_enabled:
        if data.totp is None:
            raise ApiError(401, "Se requiere el código del segundo factor (totp)", code="mfa_required",
                           extra={"mfa_required": True})
        if not consume_code(session, user, data.totp):
            record_event(session, "mfa_failed", user.id, reason="bad_or_reused_code")
            session.scalar(select(func.platform.register_login_failure(user.id, inet(client_ip()))))
            session.commit()
            raise ApiError(401, "Código del segundo factor inválido", code="mfa_invalid", extra={"mfa_required": True})
        amr = [AMR_PASSWORD, AMR_OTP]

    session.execute(select(func.platform.register_login_success(user.id, inet(client_ip()))))
    refresh = issue_refresh(user.id, amr=amr)
    _store_refresh(session, user.id, refresh)
    session.commit()
    log_event("login_success", user.id, amr=amr)
    return jsonify(_tokens(user, amr, refresh)), 200


@bp.post("/auth/refresh")
@limiter.limit(login_limit, key_func=login_ip_key)
def refresh():
    data = parse_json(RefreshIn)
    session = get_session()
    try:
        claims = decode(data.refresh_token, REFRESH)
    except TokenError as exc:
        record_event(session, "token_invalid", None, reason=str(exc), kind="refresh")
        session.commit()
        raise ApiError(401) from None

    new = issue_refresh(claims["sub"], claims["fam"], amr=claims["amr"])
    # La rotación, la detección de reuso y la contención viven en la BD, en una
    # sola transacción con SELECT ... FOR UPDATE (ADR-004 y ADR-014).
    rotation = func.platform.rotate_refresh_token(
        claims["jti"], token_hash(data.refresh_token), new.jti, new.token_hash,
        timestamptz(new.expires_at), inet(client_ip()), user_agent(),
    ).table_valued("result", "token_user_id", "token_family_id")
    row = session.execute(select(rotation)).one()
    session.commit()  # siempre: la contención de un reuso debe quedar guardada aunque se responda 401

    if row.result != "ok":
        log_event("token_reuse" if row.result == "reuse" else "token_invalid", row.token_user_id,
                  reason=row.result, kind="refresh")
        raise ApiError(401)
    user = session.get(User, row.token_user_id)
    if user is None:
        raise ApiError(401)
    return jsonify(_tokens(user, claims["amr"], new)), 200


@bp.post("/auth/logout")
def logout():
    data = parse_json(RefreshIn)
    session = get_session()
    try:
        claims = decode(data.refresh_token, REFRESH)
    except TokenError:
        raise ApiError(401) from None
    family = session.scalar(select(RefreshToken.family_id).where(
        RefreshToken.id == claims["jti"], RefreshToken.token_hash == token_hash(data.refresh_token)))
    if family is None:
        raise ApiError(401)
    session.execute(select(func.platform.revoke_token_family(family)))
    session.commit()
    return "", 204


# --- Perfil ----------------------------------------------------------------------------

@bp.get("/me")
@require_auth
def me():
    return jsonify(UserOut.of(g.current_user, _config().terms_version).model_dump(mode="json"))


@bp.patch("/me")
@require_auth
def update_me():
    data = parse_json(EmailIn)
    session = get_session()
    try:
        session.execute(update(User).where(User.id == g.current_user.id).values(email=str(data.email)))
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "No se pudo actualizar el email", code="email_unavailable") from None
    session.refresh(g.current_user)
    return jsonify(UserOut.of(g.current_user, _config().terms_version).model_dump(mode="json"))


@bp.put("/me/password")
@require_auth
@limiter.limit(login_limit, key_func=user_or_ip)
def change_password():
    data = parse_json(PasswordChangeIn)
    user, session = g.current_user, get_session()
    if _is_locked(user):
        raise _locked(user.locked_until)
    if not verify_password(user.password_hash, data.current_password):
        raise _bad_password(session, user, "password_change_wrong_current")
    # El trigger de la BD revoca todas las sesiones y registra password_changed.
    session.execute(update(User).where(User.id == user.id).values(password_hash=hash_password(data.password)))
    session.commit()
    return "", 204


@bp.get("/terms")
def current_terms():
    """Versión vigente de los términos de uso, sin sesión (para la pantalla de registro)."""
    return jsonify(current_version=_config().terms_version)


@bp.post("/me/terms")
@require_auth
def accept_terms():
    data = parse_json(TermsIn)
    current = _config().terms_version
    if data.version != current:
        raise ApiError(409, "Esa no es la versión vigente de los términos de uso", code="terms_outdated",
                       extra={"current_version": current})
    session = get_session()
    session.execute(update(User).where(User.id == g.current_user.id)
                    .values(terms_accepted_at=func.now(), terms_version=current))
    record_event(session, "terms_accepted", g.current_user.id, version=current)
    session.commit()
    session.refresh(g.current_user)
    return jsonify(UserOut.of(g.current_user, current).model_dump(mode="json"))


@bp.delete("/me")
@require_auth
@limiter.limit(login_limit, key_func=user_or_ip)
def delete_me():
    data = parse_json(DeleteAccountIn)
    user, session = g.current_user, get_session()
    if data.confirm_username.lower() != user.username.lower():
        raise ApiError(422, "Escribe tu nombre de usuario para confirmar", code="confirmation_mismatch")
    if not verify_password(user.password_hash, data.current_password):
        raise _bad_password(session, user, "account_deletion_wrong_password")
    # Con una ejecución en curso no se borra: el motor estaría escribiendo en la
    # API del usuario. La RLS limita la consulta a sus propios proyectos.
    active = session.scalar(select(func.count()).select_from(Run).where(Run.status.in_(("queued", "running"))))
    if active:
        raise ApiError(409, "Cancela tus ejecuciones activas antes de eliminar la cuenta", code="active_runs")
    try:
        # La cascada borra proyectos y todo su contenido; el trigger deja account_deleted.
        session.execute(delete(User).where(User.id == user.id))
        _bump_metric(session, "deleted_accounts")
        session.commit()
    except (InternalError, ProgrammingError, IntegrityError) as exc:
        session.rollback()
        if "último administrador" in str(exc.orig):
            raise ApiError(409, "No se puede eliminar al último administrador", code="last_admin") from None
        raise
    return "", 204
