"""Modelos de SQLAlchemy (paso 2.2).

Reflejan exactamente hardened/db/01_init.sql. La BD es la fuente de verdad:
estos modelos nunca crean tablas (ni create_all ni autogenerate sin revisar).

Importante: kotaro_app tiene permisos de INSERT y UPDATE columna por columna
(ver la sección 8 de 01_init.sql). El ORM con session.add() incluye en el
INSERT las columnas anulables aunque no se asignen (por ejemplo
locked_until = NULL), y eso falla con "permission denied". Por eso las
escrituras se hacen con insert()/update() explícitos, nombrando solo las
columnas permitidas.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, FetchedValue, ForeignKey, Integer, LargeBinary, String, Text, text
from sqlalchemy.dialects.postgresql import CITEXT, ENUM, INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import CHAR, TIMESTAMP

SCHEMA = "kotaro"

UserRole = ENUM("user", "admin", name="user_role", schema=SCHEMA, create_type=False)

SecurityEventType = ENUM(
    "login_success",
    "login_failed",
    "login_locked",
    "access_denied",
    "token_invalid",
    "token_reuse",
    "tokens_revoked",
    "rate_limited",
    "password_changed",
    "role_changed",
    "user_deleted",
    "mfa_enabled",
    "mfa_disabled",
    "mfa_failed",
    "events_purged",
    name="security_event_type",
    schema=SCHEMA,
    create_type=False,
)

TZ = TIMESTAMP(timezone=True)
NOW = text("now()")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = {"schema": SCHEMA}

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    # CITEXT, no String: con String el dialecto psycopg añade "::VARCHAR" a
    # los parámetros y la comparación se haría como text = text, sensible a
    # mayúsculas ("Alice" no encontraría a "alice"). Con CITEXT no hay cast y
    # PostgreSQL compara como citext.
    username: Mapped[str] = mapped_column(CITEXT, nullable=False)
    email: Mapped[str] = mapped_column(CITEXT, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(UserRole, nullable=False, server_default="user")
    failed_login_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )
    locked_until: Mapped[datetime | None] = mapped_column(TZ)
    password_changed_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)
    sessions_valid_after: Mapped[datetime | None] = mapped_column(TZ)  # migración 0005
    # MFA (migración 0002). Los secretos TOTP van cifrados con AES-256-GCM.
    totp_secret: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_pending: Mapped[bytes | None] = mapped_column(LargeBinary)
    mfa_enabled_at: Mapped[datetime | None] = mapped_column(TZ)
    totp_last_step: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    created_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)
    updated_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)

    @property
    def mfa_enabled(self) -> bool:
        return self.mfa_enabled_at is not None

    def __repr__(self) -> str:  # nunca incluye el hash ni el secreto TOTP
        return f"<User {self.username!r} role={self.role!r}>"


class Book(Base):
    __tablename__ = "books"
    __table_args__ = {"schema": SCHEMA}

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{SCHEMA}.users.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    # Cifrado con AES-256-GCM (migración 0003): app.routes.books lo cifra y
    # descifra; la BD y sus respaldos nunca ven el secreto en claro.
    secret_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)
    updated_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)

    def __repr__(self) -> str:  # nunca incluye el secreto
        return f"<Book {self.title!r}>"


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = {"schema": SCHEMA}

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)  # = jti
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{SCHEMA}.users.id", ondelete="CASCADE"), nullable=False
    )
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(TZ, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(TZ)
    revoked_at: Mapped[datetime | None] = mapped_column(TZ)
    replaced_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{SCHEMA}.refresh_tokens.id")
    )
    ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)


class SecurityEvent(Base):
    """Bitácora de solo inserción. kotaro_app puede insertar, pero no leer.

    SQLAlchemy añade por defecto INSERT ... RETURNING id, y RETURNING exige
    SELECT. Por eso la tabla lleva implicit_returning=False y se inserta con
    insert(SecurityEvent).values(...), nunca con session.add() (paso 2.14).
    """

    __tablename__ = "security_events"
    __table_args__ = {"schema": SCHEMA, "implicit_returning": False}

    # GENERATED ALWAYS AS IDENTITY en la BD. Sin RETURNING, SQLAlchemy pediría
    # antes un nextval() a la secuencia (aunque se declare Identity), y
    # kotaro_app no tiene permiso sobre ella. autoincrement=False +
    # FetchedValue() le indican que el valor lo genera el servidor.
    id: Mapped[int] = mapped_column(
        BigInteger, primary_key=True, autoincrement=False, server_default=FetchedValue()
    )
    event_type: Mapped[str] = mapped_column(SecurityEventType, nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{SCHEMA}.users.id", ondelete="SET NULL")
    )
    ip: Mapped[str | None] = mapped_column(INET)
    path: Mapped[str | None] = mapped_column(String(256))
    detail: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(TZ, nullable=False, server_default=NOW)
