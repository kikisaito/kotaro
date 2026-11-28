"""Esquemas de Pydantic: entrada y salida de la API.

Entrada: extra="forbid" en todos. Un campo que no está en el esquema (por
ejemplo "admin": true) es un 422, no un campo que se ignora en silencio.

Salida: los esquemas *Out deciden qué sale de la API. Nunca incluyen
password_hash, aunque alguien agregue el campo al modelo después.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator

Username = Annotated[
    str, StringConstraints(pattern=r"^[a-zA-Z0-9_]{3,32}$", strict=True)
]
Password = Annotated[str, StringConstraints(min_length=12, max_length=128, strict=True)]
# EmailStr valida el formato sin una regex propia (evita el regex DoS de VAmPI).
Email = Annotated[EmailStr, Field(max_length=254)]


class StrictIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    @field_validator("*", mode="before")
    @classmethod
    def _no_nul(cls, value):
        # PostgreSQL no admite el carácter NUL en columnas de texto: sin esta
        # regla, un "\u0000" en cualquier campo terminaba en un 500
        # (encontrado con las pruebas de escenarios no esperados).
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("no puede contener el carácter NUL (\\u0000)")
        return value


RESERVED_USERNAMES = {"_debug"}


class RegisterIn(StrictIn):
    username: Username
    email: Email
    password: Password

    @field_validator("username")
    @classmethod
    def _not_reserved(cls, value: str) -> str:
        if value.lower() in RESERVED_USERNAMES:
            raise ValueError("username reservado")
        return value


TotpCode = Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$", strict=True)]


class LoginIn(StrictIn):
    # Sin el patrón del username: un formato inválido es simplemente un
    # login fallido (401), no una pista de qué usernames son válidos.
    # Los máximos evitan que un password enorme haga trabajar a argon2.
    username: Annotated[str, StringConstraints(min_length=1, max_length=64, strict=True)]
    password: Annotated[str, StringConstraints(min_length=1, max_length=128, strict=True)]
    # Código TOTP: obligatorio solo si la cuenta tiene el MFA activo.
    totp: TotpCode | None = None


class MfaCodeIn(StrictIn):
    code: TotpCode


class MfaDisableIn(StrictIn):
    code: TotpCode
    current_password: Annotated[str, StringConstraints(min_length=1, max_length=128, strict=True)]


class RefreshIn(StrictIn):
    refresh_token: Annotated[str, StringConstraints(min_length=1, max_length=2048, strict=True)]


class EmailIn(StrictIn):
    email: Email


class PasswordChangeIn(StrictIn):
    # Compatible con VAmPI ("password" es la nueva) y además exige la actual.
    current_password: Annotated[str, StringConstraints(min_length=1, max_length=128, strict=True)]
    password: Password


class BookIn(StrictIn):
    # Mismos nombres que VAmPI. owner_id NO existe aquí: sale del token.
    book_title: Annotated[str, StringConstraints(min_length=1, max_length=200, strict=True)]
    secret: Annotated[str, StringConstraints(min_length=1, max_length=2000, strict=True)]


class PageParams(StrictIn):
    """?page=1&size=20. size máximo 50; fuera de rango -> 422 (paso 2.10)."""

    page: int = Field(default=1, ge=1, le=10_000)
    size: int = Field(default=20, ge=1, le=50)


class UserOut(BaseModel):
    """Datos completos de un usuario: solo para él mismo o un admin (paso 2.8).

    Lista blanca de campos: password_hash, contadores de login y fechas
    internas nunca salen, aunque se agreguen al modelo después.
    """

    model_config = ConfigDict(from_attributes=True, extra="ignore")

    username: str
    email: str
    role: str
    admin: bool  # mismo campo que VAmPI
    mfa_enabled: bool

    @classmethod
    def of(cls, user) -> "UserOut":
        return cls(
            username=user.username, email=user.email, role=user.role,
            admin=user.role == "admin", mfa_enabled=user.mfa_enabled,
        )
