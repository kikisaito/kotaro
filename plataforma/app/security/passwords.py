"""Hashing de contraseñas con argon2id (copia de hardened/, ADR-015).

Usa los parámetros por defecto de argon2-cffi (argon2id, perfil RFC 9106 de
bajo consumo de memoria). Si en el futuro se suben los parámetros,
check_needs_rehash() permite actualizar los hashes viejos en el siguiente
login exitoso.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()

# Hash de una contraseña que nadie conoce. El login lo verifica cuando el
# usuario no existe, para que el tiempo de respuesta no revele qué usuarios
# existen (paso 2.5).
DUMMY_HASH = _hasher.hash("kotaro-platform-dummy-password-that-never-matches")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """True si coincide. Nunca lanza por contraseña incorrecta o hash dañado."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def check_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
