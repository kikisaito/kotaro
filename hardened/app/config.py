"""Configuración leída del entorno.

Falla al arrancar si falta un secreto o es débil: una API mal configurada no
debe llegar a atender peticiones.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass

from limits import parse_many

MIN_JWT_SECRET_LENGTH = 32


class ConfigError(RuntimeError):
    """La configuración es inválida; la app no arranca."""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"Falta la variable de entorno obligatoria {name}")
    return value


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} debe ser un entero") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} debe estar entre {minimum} y {maximum}")
    return value


def _encryption_key(name: str) -> bytes:
    """32 bytes aleatorios en base64 URL-safe (scripts/gen-env.py la genera)."""
    raw = _required(name)
    try:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (ValueError, binascii.Error):
        raise ConfigError(f"{name} no es base64 válido") from None
    if len(key) != 32:
        raise ConfigError(f"{name} debe decodificar a 32 bytes (AES-256)")
    return key


@dataclass(frozen=True)
class Config:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str

    jwt_secret: str
    jwt_access_minutes: int
    jwt_refresh_days: int

    cors_origins: tuple[str, ...]

    # Llaves de cifrado de datos en reposo, por versión (security/crypto.py).
    # Fuera de la BD: un respaldo robado de la BD no basta para descifrar.
    data_encryption_keys: dict[int, bytes]

    # Rate limiting (paso 2.12). Sintaxis de la librería limits.
    login_rate_limit: str = "5 per minute"     # por IP y, aparte, por username
    global_rate_limit: str = "100 per minute"  # por usuario (o por IP sin token)

    # Respaldo del client_max_body_size de Nginx (paso 2.10).
    max_content_length: int = 16 * 1024

    @classmethod
    def from_env(cls) -> "Config":
        jwt_secret = _required("JWT_SECRET")
        if len(jwt_secret) < MIN_JWT_SECRET_LENGTH:
            raise ConfigError(
                f"JWT_SECRET debe tener al menos {MIN_JWT_SECRET_LENGTH} caracteres"
            )

        origins = tuple(
            o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()
        )
        if "*" in origins:
            raise ConfigError("CORS_ORIGINS no puede contener '*'")

        login_limit = os.environ.get("LOGIN_RATE_LIMIT", cls.login_rate_limit).strip()
        global_limit = os.environ.get("GLOBAL_RATE_LIMIT", cls.global_rate_limit).strip()
        for name, value in (("LOGIN_RATE_LIMIT", login_limit), ("GLOBAL_RATE_LIMIT", global_limit)):
            try:
                parse_many(value)
            except ValueError as exc:
                raise ConfigError(f"{name} no es un límite válido: {value!r}") from exc

        return cls(
            data_encryption_keys={1: _encryption_key("DATA_ENCRYPTION_KEY")},
            login_rate_limit=login_limit,
            global_rate_limit=global_limit,
            db_host=_required("DB_HOST"),
            db_port=_int("DB_PORT", 5432, 1, 65535),
            db_name=_required("DB_NAME"),
            db_user=_required("DB_USER"),
            db_password=_required("DB_PASSWORD"),
            jwt_secret=jwt_secret,
            # El refresh tiene un tope de 30 días también en la BD (CHECK).
            jwt_access_minutes=_int("JWT_ACCESS_MINUTES", 15, 1, 60),
            jwt_refresh_days=_int("JWT_REFRESH_DAYS", 7, 1, 30),
            cors_origins=origins,
        )
