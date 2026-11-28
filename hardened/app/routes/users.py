"""Endpoints de usuarios con verificación de propiedad (paso 2.8; API1 y API3).

Regla general: un usuario solo ve y modifica sus propios datos; el admin ve
los de cualquiera y es el único que borra. Aquí la respuesta a "no es tuyo"
es 403 (no 404): los usernames ya son visibles en GET /users/v1, así que un
403 no revela nada nuevo. Ver docs/esquema.md y PLAN.md.

GET /users/v1/_debug no existe (404): se elimina el endpoint de depuración
que en VAmPI expone contraseñas (API9).
"""

from __future__ import annotations

import re

from flask import Blueprint, g, jsonify
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from ..db import get_session, inet
from ..errors import ApiError
from ..models import User
from ..schemas import EmailIn, PageParams, PasswordChangeIn, UserOut
from ..security.decorators import is_admin_session, require_admin, require_auth
from ..security.events import log_event, record_event
from ..security.passwords import hash_password, verify_password
from ..validation import parse_json, parse_query

bp = Blueprint("users", __name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")


def _valid_username(username: str) -> str:
    # Un username con formato imposible no puede existir: 404 sin ir a la BD.
    if not USERNAME_RE.fullmatch(username):
        raise ApiError(404)
    return username


def _is_self(username: str) -> bool:
    # citext en la BD: "Alice" y "alice" son el mismo usuario.
    return g.current_user.username.lower() == username.lower()


def _deny(reason: str, target: str) -> ApiError:
    session = get_session()
    record_event(session, "access_denied", g.current_user.id, reason=reason, target=target)
    session.commit()
    return ApiError(403)


def _require_self(username: str, action: str) -> None:
    if not _is_self(username):
        raise _deny(action, username)


@bp.route("/users/v1/_debug", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
def debug_removed():
    # Ruta explícita: tiene prioridad sobre /users/v1/<username>, así que
    # responde 404 para todos, con o sin token (cierre de API9).
    raise ApiError(404)


@bp.get("/me")
@require_auth
def me():
    return jsonify(data=UserOut.of(g.current_user).model_dump(), status="success")


@bp.get("/users/v1")
@require_auth
def list_users():
    params = parse_query(PageParams)
    session = get_session()
    total = session.scalar(select(func.count()).select_from(User))
    usernames = session.scalars(
        select(User.username)
        .order_by(User.username)
        .limit(params.size)
        .offset((params.page - 1) * params.size)
    ).all()
    # Solo username: sin emails ni ningún otro dato (API3).
    return jsonify(
        users=[{"username": u} for u in usernames],
        page=params.page,
        size=params.size,
        total=total,
    )


@bp.get("/users/v1/<username>")
@require_auth
def get_user(username: str):
    _valid_username(username)
    current = g.current_user
    # Ver los datos de otro usuario es una función de admin: exige sesión con MFA.
    if not (_is_self(username) or is_admin_session(current)):
        # 403 sin consultar la BD: la respuesta no depende de si existe.
        raise _deny("read_other_user", username)

    user = get_session().scalar(select(User).where(User.username == username))
    if user is None:
        raise ApiError(404)
    return jsonify(UserOut.of(user).model_dump())


@bp.put("/users/v1/<username>/email")
@require_auth
def update_email(username: str):
    _valid_username(username)
    _require_self(username, "update_other_email")
    data = parse_json(EmailIn)  # EmailStr, no una regex propia: sin regex DoS

    session = get_session()
    try:
        session.execute(
            update(User).where(User.id == g.current_user.id).values(email=str(data.email))
        )
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "No se pudo actualizar el email") from None
    return "", 204


@bp.put("/users/v1/<username>/password")
@require_auth
def update_password(username: str):
    _valid_username(username)
    _require_self(username, "update_other_password")
    data = parse_json(PasswordChangeIn)

    current = g.current_user
    session = get_session()
    if not verify_password(current.password_hash, data.current_password):
        # Probar contraseñas aquí cuenta como un login fallido (bloqueo
        # progresivo): un token robado no sirve para adivinar la contraseña.
        session.execute(select(func.kotaro.register_login_failure(current.id, inet(None))))
        session.commit()
        log_event("login_failed", current.id, reason="wrong_current_password")
        raise ApiError(403, "La contraseña actual no es correcta")

    # El trigger de la BD revoca todos los refresh tokens del usuario y
    # registra password_changed. Los access tokens emitidos antes del cambio
    # dejan de servir (require_auth compara iat con password_changed_at).
    session.execute(
        update(User)
        .where(User.id == current.id)
        .values(password_hash=hash_password(data.password))
    )
    session.commit()
    log_event("password_changed", current.id)
    return "", 204


@bp.delete("/users/v1/<username>")
@require_admin
def delete_user(username: str):
    _valid_username(username)
    session = get_session()
    try:
        result = session.execute(delete(User).where(User.username == username))
        session.commit()
    except DBAPIError as exc:
        session.rollback()
        # Trigger tg_users_protect_last_admin (check_violation, SQLSTATE 23514).
        if getattr(exc.orig, "sqlstate", None) == "23514":
            raise ApiError(409, "No se puede eliminar al último administrador") from None
        raise
    if result.rowcount == 0:
        raise ApiError(404)
    # El trigger de la BD registra user_deleted en la bitácora.
    log_event("user_deleted", g.current_user.id, target=username)
    return jsonify(message="User deleted.", status="success"), 200
