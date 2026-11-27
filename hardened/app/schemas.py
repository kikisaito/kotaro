"""Esquemas de Pydantic: entrada y salida de la API.

Entrada: extra="forbid" en todos. Un campo que no está en el esquema (por
ejemplo "admin": true) es un 422, no un campo que se ignora en silencio.

Salida: los esquemas *Out deciden qué sale de la API. Nunca incluyen
password_hash, aunque alguien agregue el campo al modelo después.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

Username = Annotated[
    str, StringConstraints(pattern=r"^[a-zA-Z0-9_]{3,32}$", strict=True)
]
Password = Annotated[str, StringConstraints(min_length=12, max_length=128, strict=True)]
# EmailStr valida el formato sin una regex propia (evita el regex DoS de VAmPI).
Email = Annotated[EmailStr, Field(max_length=254)]


class StrictIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class RegisterIn(StrictIn):
    username: Username
    email: Email
    password: Password


class UserOut(BaseModel):
    """Datos completos de un usuario: solo para él mismo o un admin (paso 2.8)."""

    model_config = ConfigDict(from_attributes=True)

    username: str
    email: str
    role: str
