"""Verificación del segundo factor con protección contra repetición (copia de hardened/, ADR-015)."""

from __future__ import annotations

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..models import User
from . import totp
from .crypto import DecryptionError, decrypt

PURPOSE_ACTIVE = "totp"
PURPOSE_PENDING = "totp_pending"


def active_secret(user: User) -> str:
    return decrypt(user.totp_secret, purpose=PURPOSE_ACTIVE, row_id=user.id)


def consume_code(session: Session, user: User, code: str) -> bool:
    """True si el código es válido y no se había usado antes.

    El paso aceptado se guarda con un UPDATE condicional y atómico
    (`WHERE totp_last_step < paso`): si dos peticiones presentan el mismo
    código a la vez, solo una gana. Así un código interceptado no sirve dos
    veces, ni siquiera en paralelo.
    """
    if user.totp_secret is None:
        return False
    try:
        secret = active_secret(user)
    except DecryptionError:
        return False  # fila alterada o llave equivocada: se trata como código inválido
    step = totp.verify(secret, code, after_step=user.totp_last_step)
    if step is None:
        return False
    won = session.execute(
        update(User)
        .where(User.id == user.id, User.totp_last_step < step)
        .values(totp_last_step=step)
    ).rowcount
    return bool(won)
