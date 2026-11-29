"""Esquemas de Pydantic de la plataforma: entrada y salida.

Entrada: extra="forbid" en todos (un campo desconocido, como "role", es un
422) y ningún carácter NUL. Salida: los esquemas *Out son la lista blanca de
lo que sale de la API.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator, model_validator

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
    created_at: datetime          # «Miembro desde» (hindama B1)
    terms: TermsOut

    @classmethod
    def of(cls, user, current_terms: str) -> "UserOut":
        return cls(
            id=str(user.id), username=user.username, email=user.email, role=user.role,
            mfa_enabled=user.mfa_enabled, created_at=user.created_at,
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


# --- Identidades y recursos (fase 5) ---------------------------------------------------

Secret = Annotated[str, StringConstraints(min_length=1, max_length=4096, strict=True)]
FieldPath = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,100}$", strict=True)]
HeaderName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$", strict=True)]
IdentityRole = Annotated[str, StringConstraints(pattern=r"^(admin|user|other)$", strict=True)]
AuthType = Annotated[str, StringConstraints(pattern=r"^(login|bearer|cookie|header)$", strict=True)]
ResourceType = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,60}$", strict=True)]
ResourceValue = Annotated[str, StringConstraints(min_length=1, max_length=200, strict=True)]


class CredentialIn(StrictIn):
    """Solo los campos del tipo de la identidad (credential_problem lo comprueba)."""

    token: Secret | None = None                                   # bearer
    value: Secret | None = None                                   # cookie y header
    username: Annotated[str, StringConstraints(min_length=1, max_length=256, strict=True)] | None = None  # login
    password: Annotated[str, StringConstraints(min_length=1, max_length=256, strict=True)] | None = None  # login
    username_field: FieldPath | None = None                       # login: nombre del campo (por defecto "username")
    password_field: FieldPath | None = None                       # login: por defecto "password"
    token_field: FieldPath | None = None                          # login: ruta del token en la respuesta ("data.token")


_REQUIRED = {"bearer": {"token"}, "cookie": {"value"}, "header": {"value"}, "login": {"username", "password"}}
_ALLOWED = {"bearer": {"token"}, "cookie": {"value"}, "header": {"value"},
            "login": {"username", "password", "username_field", "password_field", "token_field"}}


def credential_problem(auth_type: str, credential: dict, field_name: str | None) -> str | None:
    """Motivo por el que la credencial no vale para ese tipo, o None."""
    from .engine.auth import FORBIDDEN_HEADERS

    present = {k for k, v in credential.items() if v is not None}
    if not _REQUIRED[auth_type] <= present:
        return f"faltan campos para {auth_type}: {', '.join(sorted(_REQUIRED[auth_type] - present))}"
    if present - _ALLOWED[auth_type]:
        return f"campos que no corresponden a {auth_type}: {', '.join(sorted(present - _ALLOWED[auth_type]))}"
    if auth_type in ("cookie", "header") and not field_name:
        return "field_name es obligatorio (el nombre de la cookie o de la cabecera)"
    if auth_type in ("bearer", "login") and field_name:
        return "field_name solo aplica a cookie y header"
    if auth_type == "header" and field_name.lower() in FORBIDDEN_HEADERS:
        return f"la cabecera {field_name} no se puede usar como credencial"
    # Un salto de línea en una cabecera permitiría inyectar otras (CRLF injection).
    if any(ch in str(credential[k]) for k in present for ch in ("\r", "\n")):
        return "la credencial no puede contener saltos de línea"
    return None


class IdentityIn(StrictIn):
    name: Annotated[str, StringConstraints(min_length=1, max_length=60, strict=True)]
    role: IdentityRole = "user"
    role_label: Annotated[str, StringConstraints(max_length=60, strict=True)] | None = None
    auth_type: AuthType
    credential: CredentialIn
    field_name: HeaderName | None = None
    login_operation_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _consistent(self):
        problem = credential_problem(self.auth_type, self.credential.model_dump(), self.field_name)
        if problem:
            raise ValueError(problem)
        if (self.auth_type == "login") != (self.login_operation_id is not None):
            raise ValueError("login_operation_id es obligatorio con login, y solo con login")
        return self


class IdentityPatch(StrictIn):
    name: Annotated[str, StringConstraints(min_length=1, max_length=60, strict=True)] | None = None
    role: IdentityRole | None = None
    role_label: Annotated[str, StringConstraints(max_length=60, strict=True)] | None = None
    credential: CredentialIn | None = None
    field_name: HeaderName | None = None
    login_operation_id: uuid.UUID | None = None


class IdentityTestIn(StrictIn):
    operation_id: uuid.UUID | None = None


class ResourceIn(StrictIn):
    identity_id: uuid.UUID
    resource_type: ResourceType
    value: ResourceValue


class ResourcePatch(StrictIn):
    identity_id: uuid.UUID | None = None
    resource_type: ResourceType | None = None
    value: ResourceValue | None = None


class DiscoverIn(StrictIn):
    pass


# --- Ejecuciones (fase 6) ----------------------------------------------------------------

class LimitsIn(StrictIn):
    """Límites por ejecución (RF-47 de hindama)."""

    rps: float = Field(default=5, ge=0.5, le=20)
    max_requests: int = Field(default=1000, ge=1, le=5000)
    max_minutes: int = Field(default=15, ge=1, le=30)


class RunIn(StrictIn):
    modules: list[Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,40}$", strict=True)]] = Field(
        min_length=1, max_length=10)
    limits: LimitsIn = Field(default_factory=LimitsIn)
    # Módulos de riesgo medio o alto: hay que confirmarlo en cada ejecución (RF-46).
    confirm_risk: bool = False


# --- Hallazgos (fase 9) -------------------------------------------------------------------

class FindingAcceptIn(StrictIn):
    # accepted_risk: se conoce y se asume; false_positive: Kotaro se equivocó.
    reason: Annotated[str, StringConstraints(pattern=r"^(accepted_risk|false_positive)$", strict=True)]
    justification: Annotated[str, StringConstraints(min_length=10, max_length=1000, strip_whitespace=True, strict=True)]
