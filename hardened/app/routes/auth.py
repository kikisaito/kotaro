"""Registro y autenticación.

Paso 2.4: registro (cierra el mass assignment de API3).
Pasos 2.5 y 2.6 agregan login, refresh y logout.
"""

from __future__ import annotations

from flask import Blueprint, jsonify
from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError

from ..db import get_session
from ..errors import ApiError
from ..models import User
from ..schemas import RegisterIn
from ..security.passwords import hash_password
from ..validation import parse_json

bp = Blueprint("auth", __name__)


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
