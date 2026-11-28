"""Fixtures compartidas de las pruebas (paso 2.15).

Las pruebas corren contra una BD PostgreSQL real (servicio db-test),
inicializada con el mismo 01_init.sql que la de producción: así se prueban
también RLS, triggers, funciones y permisos por columna.

- La app se conecta como kotaro_app, igual que en producción.
- Los datos de prueba se crean como kotaro_owner (como el seed).
- Cada prueba usa usuarios con nombres únicos: no hace falta limpiar la BD
  entre pruebas (y la bitácora, de solo inserción, no se podría limpiar).
- El almacenamiento del rate limiter se reinicia antes de cada prueba.
- Antes de nada se aplican las migraciones de Alembic (como kotaro_owner):
  las pruebas cubren el esquema migrado, no solo el de 01_init.sql.
"""

from __future__ import annotations

import itertools
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from argon2 import PasswordHasher
from sqlalchemy import URL, create_engine, text

from app import create_app
from app.config import Config
from app.security import totp
from app.security.crypto import encrypt
from app.security.mfa import PURPOSE_ACTIVE
from app.security.ratelimit import limiter
from app.security.tokens import ALGORITHM, AUDIENCE, ISSUER


def run_alembic(action: str = "upgrade", target: str = "head") -> None:
    """Corre Alembic como kotaro_owner (lo usan el arranque y las pruebas de migraciones)."""
    from alembic import command
    from alembic.config import Config as AlembicConfig

    saved = {k: os.environ.get(k) for k in ("DB_USER", "DB_PASSWORD")}
    os.environ["DB_USER"] = "kotaro_owner"
    os.environ["DB_PASSWORD"] = os.environ["OWNER_DB_PASSWORD"]
    try:
        cfg = AlembicConfig(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
        getattr(command, action)(cfg, target)
    finally:
        for k, v in saved.items():
            os.environ[k] = v


run_alembic()

# Hash rápido para los datos de prueba (la app verifica cualquier argon2id).
_fast_hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
_ip_counter = itertools.count(1)


@dataclass
class UserInfo:
    id: uuid.UUID
    username: str
    password: str
    email: str
    role: str
    totp_secret: str | None = None  # base32, si la cuenta tiene MFA


def totp_now(user: UserInfo) -> str:
    return totp.code_at(user.totp_secret, totp.current_step())


@pytest.fixture(scope="session")
def config() -> Config:
    return Config.from_env()


@pytest.fixture(scope="session")
def app(config):
    app = create_app(config)
    yield app
    app.extensions["kotaro.engine"].dispose()


@pytest.fixture(scope="session")
def owner_engine(config):
    """Conexión como kotaro_owner, para crear datos y comprobar la BD."""
    engine = create_engine(
        URL.create(
            "postgresql+psycopg",
            username="kotaro_owner",
            password=os.environ["OWNER_DB_PASSWORD"],
            host=config.db_host,
            port=config.db_port,
            database=config.db_name,
        )
    )
    Api.owner_engine = engine
    yield engine
    Api.owner_engine = None
    engine.dispose()


@pytest.fixture(scope="session")
def app_engine(app):
    """El engine de la app (kotaro_app), para pruebas de privilegios."""
    return app.extensions["kotaro.engine"]


@pytest.fixture(autouse=True)
def _reset_rate_limits(app):
    with app.app_context():
        limiter.reset()
    yield


@pytest.fixture
def client(app):
    return app.test_client()


def new_ip() -> str:
    n = next(_ip_counter)
    return f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"


class Api:
    """Cliente de prueba con una IP propia y helpers de JSON y auth."""

    # Lo fija la fixture owner_engine: permite "olvidar" el último código TOTP
    # usado, para que las pruebas puedan iniciar sesión varias veces en los
    # mismos 30 s (la protección anti-repetición se prueba aparte).
    owner_engine = None

    def __init__(self, client, ip: str | None = None):
        self.client = client
        self.ip = ip or new_ip()

    def request(self, method, path, json=None, token=None, headers=None, ip=None, **kw):
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        return self.client.open(
            path,
            method=method,
            json=json,
            headers=h,
            environ_base={"REMOTE_ADDR": ip or self.ip},
            **kw,
        )

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, json=None, **kw):
        return self.request("POST", path, json=json, **kw)

    def put(self, path, json=None, **kw):
        return self.request("PUT", path, json=json, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def login(self, user: UserInfo, password: str | None = None, totp_code: str | None = None, **kw):
        body = {"username": user.username, "password": password or user.password}
        if totp_code is not None:
            body["totp"] = totp_code
        elif user.totp_secret:
            if Api.owner_engine is not None:
                with Api.owner_engine.begin() as conn:
                    conn.execute(text("UPDATE kotaro.users SET totp_last_step = 0 WHERE id = :i"),
                                 {"i": user.id})
            body["totp"] = totp_now(user)
        return self.post("/users/v1/login", body, **kw)

    def tokens(self, user: UserInfo) -> dict:
        r = self.login(user)
        assert r.status_code == 200, r.get_json()
        return r.get_json()

    def token(self, user: UserInfo) -> str:
        return self.tokens(user)["auth_token"]


@pytest.fixture
def api(client):
    return Api(client)


@pytest.fixture
def make_user(owner_engine, config):
    """Crea un usuario como kotaro_owner (el único que puede fijar el rol).

    Un admin siempre se crea con MFA (la BD no admite un admin sin él).
    mfa=True activa el MFA también a un usuario normal.
    """

    def _make(role: str = "user", password: str | None = None, mfa: bool | None = None) -> UserInfo:
        username = f"u{uuid.uuid4().hex[:12]}"
        password = password or f"Pw-{uuid.uuid4().hex}"
        email = f"{username}@example.com"
        user_id = uuid.uuid4()
        with_mfa = role == "admin" if mfa is None else mfa
        secret = totp.new_secret() if with_mfa else None
        blob = (encrypt(secret, purpose=PURPOSE_ACTIVE, row_id=user_id,
                        key=config.data_encryption_keys[1]) if secret else None)
        with owner_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO kotaro.users (id, username, email, password_hash, role, "
                    "totp_secret, mfa_enabled_at) VALUES (:i, :u, :e, :h, CAST(:r AS kotaro.user_role), "
                    ":t, CASE WHEN CAST(:t AS bytea) IS NULL THEN NULL ELSE now() END)"
                ),
                {"i": user_id, "u": username, "e": email, "h": _fast_hasher.hash(password),
                 "r": role, "t": blob},
            )
        return UserInfo(user_id, username, password, email, role, secret)

    return _make


@pytest.fixture
def make_book(owner_engine, config):
    """Crea un libro como kotaro_owner, con el secreto cifrado igual que la API."""

    def _make(owner: UserInfo, title: str | None = None, secret: str | None = None) -> dict:
        title = title or f"libro-{uuid.uuid4().hex[:8]}"
        secret = secret or f"secreto-{uuid.uuid4().hex}"
        book_id = uuid.uuid4()
        blob = encrypt(secret, purpose="book_secret", row_id=book_id, key=config.data_encryption_keys[1])
        with owner_engine.begin() as conn:
            conn.execute(
                text("INSERT INTO kotaro.books (id, owner_id, title, secret_enc) VALUES (:i, :o, :t, :s)"),
                {"i": book_id, "o": owner.id, "t": title, "s": blob},
            )
        return {"id": book_id, "title": title, "secret": secret}

    return _make


@pytest.fixture
def db_scalar(owner_engine):
    """Consulta de un solo valor como kotaro_owner."""

    def _q(sql: str, **params):
        with owner_engine.connect() as conn:
            return conn.execute(text(sql), params).scalar()

    return _q


@pytest.fixture
def forge_token(config):
    """Firma tokens a mano para probar casos que la API nunca emitiría."""

    def _forge(sub, *, key=None, alg=ALGORITHM, type_="access", age=0, ttl=900, amr=("pwd",), **extra):
        now = datetime.now(timezone.utc) - timedelta(seconds=age)
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(sub),
            "type": type_,
            "jti": str(uuid.uuid4()),
            "role": "user",
            "amr": list(amr),
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(seconds=ttl),
            **extra,
        }
        return jwt.encode(claims, key or config.jwt_secret, algorithm=alg)

    return _forge


def body_without_request_id(response) -> dict:
    data = response.get_json() or {}
    return {k: v for k, v in data.items() if k != "request_id"}
