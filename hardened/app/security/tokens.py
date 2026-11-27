"""JWT de acceso y de refresco (pasos 2.5 y 2.6).

- HS256 con JWT_SECRET. Al verificar se exige algorithms=["HS256"]: un token
  con "alg": "none" o firmado con otro algoritmo se rechaza.
- Se exigen exp, iat, sub, jti, iss, aud y type. El type evita usar un
  refresh token como access token y viceversa.
- Del refresh token solo se guarda su hash SHA-256 en la BD.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from flask import current_app

ALGORITHM = "HS256"
ISSUER = "kotaro-api"
AUDIENCE = "kotaro"
LEEWAY_SECONDS = 10

ACCESS = "access"
REFRESH = "refresh"


class TokenError(Exception):
    """Token inválido, vencido, mal firmado o del tipo equivocado."""


@dataclass(frozen=True)
class IssuedRefresh:
    token: str
    jti: uuid.UUID
    family_id: uuid.UUID
    token_hash: str
    expires_at: datetime


def _config():
    return current_app.extensions["kotaro.config"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def token_hash(token: str) -> str:
    """SHA-256 en hex: lo único que la BD guarda de un refresh token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _encode(claims: dict) -> str:
    return jwt.encode(claims, _config().jwt_secret, algorithm=ALGORITHM)


def issue_access(user_id: uuid.UUID, role: str) -> str:
    now = _now()
    return _encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(user_id),
            # Informativo: la autorización usa el rol leído de la BD (paso 2.7).
            "role": role,
            "type": ACCESS,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=_config().jwt_access_minutes),
        }
    )


def issue_refresh(user_id: uuid.UUID, family_id: uuid.UUID | None = None) -> IssuedRefresh:
    now = _now()
    jti = uuid.uuid4()
    family_id = family_id or uuid.uuid4()
    expires_at = (now + timedelta(days=_config().jwt_refresh_days)).replace(microsecond=0)
    token = _encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(user_id),
            "type": REFRESH,
            "jti": str(jti),
            "fam": str(family_id),
            "iat": now,
            "nbf": now,
            "exp": expires_at,
        }
    )
    return IssuedRefresh(token, jti, family_id, token_hash(token), expires_at)


def decode(token: str, expected_type: str) -> dict:
    """Verifica firma, algoritmo, fechas, emisor, audiencia y tipo."""
    try:
        claims = jwt.decode(
            token,
            _config().jwt_secret,
            algorithms=[ALGORITHM],
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud", "type"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from None

    if claims.get("type") != expected_type:
        raise TokenError("wrong_type")
    try:
        claims["sub"] = uuid.UUID(claims["sub"])
        claims["jti"] = uuid.UUID(claims["jti"])
        if expected_type == REFRESH:
            claims["fam"] = uuid.UUID(claims["fam"])
    except (KeyError, ValueError, TypeError):
        raise TokenError("bad_claims") from None
    return claims
