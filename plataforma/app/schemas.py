"""Esquemas de Pydantic de la plataforma: entrada y salida.

Entrada: extra="forbid" en todos (un campo desconocido, como "role", es un
422) y ningún carácter NUL. Salida: los esquemas *Out son la lista blanca de
lo que sale de la API.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator

Username = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_]{3,32}$", strict=True)]
Password = Annotated[str, StringConstraints(min_length=12, max_length=128, strict=True)]
AnyPassword = Annotated[str, StringConstraints(min_length=1, max_length=128, strict=True)]
Email = Annotated[EmailStr, Field(max_length=254)]
TotpCode = Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$", strict=True)]
UUIDStr = uuid.UUID


class StrictIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    @field_validator("*", mode="before")
    @classmethod
    def _no_nul(cls, value):
        # PostgreSQL no admite NUL en columnas de texto (lección del laboratorio).
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("no puede contener el carácter NUL (\\u0000)")
        return value


class RegisterIn(StrictIn):
    username: Username
    email: Email
    password: Password


class LoginIn(StrictIn):
    # Sin el patrón del username: un formato inválido es un login fallido (401).
    username: Annotated[str, StringConstraints(min_length=1, max_length=64, strict=True)]
    password: AnyPassword
    totp: TotpCode | None = None


class RefreshIn(StrictIn):
    refresh_token: Annotated[str, StringConstraints(min_length=1, max_length=2048, strict=True)]


class EmailIn(StrictIn):
    email: Email


class PasswordChangeIn(StrictIn):
    current_password: AnyPassword
    password: Password


class TermsIn(StrictIn):
    # Se acepta una versión concreta: si cambian mientras el usuario los lee, no
    # se le da por aceptada una versión que no vio.
    version: Annotated[str, StringConstraints(min_length=1, max_length=20, strict=True)]


class DeleteAccountIn(StrictIn):
    current_password: AnyPassword
    # Confirmación escrita, como en hindama: borrar la cuenta borra todo.
    confirm_username: Annotated[str, StringConstraints(min_length=1, max_length=64, strict=True)]


class MfaCodeIn(StrictIn):
    code: TotpCode


class MfaDisableIn(StrictIn):
    code: TotpCode
    current_password: AnyPassword


class TermsOut(BaseModel):
    current_version: str
    accepted_version: str | None
    accepted_at: datetime | None
    accepted: bool


class UserOut(BaseModel):
    """Datos del propio usuario. Sin hash, contadores ni secretos, aunque se agreguen al modelo."""

    id: str
    username: str
    email: str
    role: str
    mfa_enabled: bool
    terms: TermsOut

    @classmethod
    def of(cls, user, current_terms: str) -> "UserOut":
        return cls(
            id=str(user.id), username=user.username, email=user.email, role=user.role,
            mfa_enabled=user.mfa_enabled,
            terms=TermsOut(current_version=current_terms, accepted_version=user.terms_version,
                           accepted_at=user.terms_accepted_at,
                           accepted=user.terms_version == current_terms),
        )


class TokensOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int


# --- Proyectos (fase 3) -----------------------------------------------------------------

ProjectName = Annotated[str, StringConstraints(min_length=1, max_length=100, strict=True)]
Description = Annotated[str, StringConstraints(max_length=500, strict=True)]
BaseUrl = Annotated[str, StringConstraints(min_length=8, max_length=2048, strict=True)]


class ProjectIn(StrictIn):
    name: ProjectName
    description: Description | None = None
    base_url: BaseUrl

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("no puede estar vacío")
        return value.strip()


class ProjectPatch(StrictIn):
    name: ProjectName | None = None
    description: Description | None = None
    base_url: BaseUrl | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value):
        if value is not None and not value.strip():
            raise ValueError("no puede estar vacío")
        return value.strip() if value else value


class ProjectDeleteIn(StrictIn):
    # Confirmación escrita del nombre, como en hindama (RF-14).
    confirm_name: Annotated[str, StringConstraints(min_length=1, max_length=100, strict=True)]


class VerificationCheckIn(StrictIn):
    method: Annotated[str, StringConstraints(pattern=r"^(file|dns|lab)$", strict=True)]


# --- Contrato y política (fase 4) -----------------------------------------------------

Policy = Annotated[str, StringConstraints(
    pattern=r"^(public|authenticated|owner_only|owner_or_admin|admin_only)$", strict=True)]
OwnerField = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.\[\]-]+$",
                                              strict=True)]


class ContractUrlIn(StrictIn):
    url: Annotated[str, StringConstraints(min_length=8, max_length=2048, strict=True)]


class ResourceParameterIn(StrictIn):
    name: Annotated[str, StringConstraints(min_length=1, max_length=100, strict=True)]
    type: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,60}$", strict=True)]


class OperationPatch(StrictIn):
    # policy: null = quitar la confirmación (el motor deja de usar la operación).
    policy: Policy | None = None
    owner_field: OwnerField | None = None
    resource_parameters: list[ResourceParameterIn] | None = Field(default=None, max_length=20)


class OperationsBulkIn(StrictIn):
    operation_ids: list[UUIDStr] = Field(min_length=1, max_length=500)
    policy: Policy | None
    owner_field: OwnerField | None = None
