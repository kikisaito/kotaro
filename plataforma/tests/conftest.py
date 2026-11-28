"""Fixtures de las pruebas de la plataforma.

Corren contra una PostgreSQL real y efímera (servicio platform-db-test),
inicializada con el mismo plataforma/db/01_init.sql que la de verdad. Antes
de nada se aplican las migraciones como platform_owner.
"""

from __future__ import annotations

import itertools
import os
import uuid
from dataclasses import dataclass

import pytest
from argon2 import PasswordHasher
from sqlalchemy import URL, create_engine, text

from app import create_app
from app.config import Config
from app.security import totp
from app.security.crypto import encrypt
from app.security.mfa import PURPOSE_ACTIVE
from app.security.ratelimit import limiter


def run_alembic(action: str = "upgrade", target: str = "head") -> None:
    from alembic import command
    from alembic.config import Config as AlembicConfig

    saved = {k: os.environ.get(k) for k in ("DB_USER", "DB_PASSWORD")}
    os.environ["DB_USER"] = "platform_owner"
    os.environ["DB_PASSWORD"] = os.environ["PLATFORM_OWNER_DB_PASSWORD"]
    try:
        cfg = AlembicConfig(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
        getattr(command, action)(cfg, target)
    finally:
        for k, v in saved.items():
            os.environ[k] = v


run_alembic()


def _engine(config: Config, user: str, password_env: str):
    return create_engine(URL.create(
        "postgresql+psycopg", username=user, password=os.environ[password_env],
        host=config.db_host, port=config.db_port, database=config.db_name))


@pytest.fixture(scope="session")
def config() -> Config:
    return Config.from_env()


@pytest.fixture(scope="session")
def app(config):
    app = create_app(config)
    yield app
    app.extensions["kotaro.engine"].dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(scope="session")
def app_engine(app):
    return app.extensions["kotaro.engine"]


@pytest.fixture(scope="session")
def owner_engine(config):
    engine = _engine(config, "platform_owner", "PLATFORM_OWNER_DB_PASSWORD")
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def worker_engine(config):
    engine = _engine(config, "platform_worker", "PLATFORM_WORKER_DB_PASSWORD")
    yield engine
    engine.dispose()


# --- Usuarios y cliente de la API ----------------------------------------------------

_fast_hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
_ip_counter = itertools.count(1)


@dataclass
class UserInfo:
    id: uuid.UUID
    username: str
    password: str
    email: str
    role: str
    totp_secret: str | None = None


def totp_now(user: UserInfo) -> str:
    return totp.code_at(user.totp_secret, totp.current_step())


def new_ip() -> str:
    n = next(_ip_counter)
    return f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"


@pytest.fixture(autouse=True)
def _reset_rate_limits(app):
    with app.app_context():
        limiter.reset()
    yield


class Api:
    """Cliente de prueba con IP propia y ayudas de JSON y autenticación."""

    owner_engine = None  # para "olvidar" el último paso TOTP entre logins de una prueba

    def __init__(self, client, ip: str | None = None):
        self.client = client
        self.ip = ip or new_ip()

    def request(self, method, path, json=None, token=None, headers=None, ip=None, **kw):
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        return self.client.open(path, method=method, json=json, headers=h,
                                environ_base={"REMOTE_ADDR": ip or self.ip}, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, json=None, **kw):
        return self.request("POST", path, json=json, **kw)

    def put(self, path, json=None, **kw):
        return self.request("PUT", path, json=json, **kw)

    def patch(self, path, json=None, **kw):
        return self.request("PATCH", path, json=json, **kw)

    def delete(self, path, json=None, **kw):
        return self.request("DELETE", path, json=json, **kw)

    def login(self, user: UserInfo, password: str | None = None, totp_code: str | None = None, **kw):
        body = {"username": user.username, "password": password or user.password}
        if totp_code is not None:
            body["totp"] = totp_code
        elif user.totp_secret:
            if Api.owner_engine is not None:
                with Api.owner_engine.begin() as conn:
                    conn.execute(text("UPDATE platform.users SET totp_last_step = 0 WHERE id = :i"), {"i": user.id})
            body["totp"] = totp_now(user)
        return self.post("/auth/login", body, **kw)

    def tokens(self, user: UserInfo) -> dict:
        r = self.login(user)
        assert r.status_code == 200, r.get_json()
        return r.get_json()

    def token(self, user: UserInfo) -> str:
        return self.tokens(user)["access_token"]


@pytest.fixture
def api(client, owner_engine):
    Api.owner_engine = owner_engine
    return Api(client)


@pytest.fixture
def make_account(owner_engine, config):
    """Crea un usuario como platform_owner (el único que fija el rol).

    Un admin siempre lleva MFA (la BD no admite otro). terms=True: ya aceptó
    la versión vigente de los términos.
    """

    def _make(role: str = "analyst", password: str | None = None, mfa: bool | None = None,
              terms: bool = True) -> UserInfo:
        username = f"u{uuid.uuid4().hex[:12]}"
        password = password or f"Pw-{uuid.uuid4().hex}"
        user_id = uuid.uuid4()
        with_mfa = role == "admin" if mfa is None else mfa
        secret = totp.new_secret() if with_mfa else None
        blob = encrypt(secret, purpose=PURPOSE_ACTIVE, row_id=user_id,
                       key=config.data_encryption_keys[1]) if secret else None
        with owner_engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO platform.users (id, username, email, password_hash, role, totp_secret, mfa_enabled_at, "
                "terms_accepted_at, terms_version) VALUES (:i, :u, :e, :h, :r, :t, "
                "CASE WHEN CAST(:t AS bytea) IS NULL THEN NULL ELSE now() END, "
                "CASE WHEN :terms THEN now() END, CASE WHEN :terms THEN CAST(:v AS text) END)"),
                {"i": user_id, "u": username, "e": f"{username}@example.com", "h": _fast_hasher.hash(password),
                 "r": role, "t": blob, "terms": terms, "v": config.terms_version})
        return UserInfo(user_id, username, password, f"{username}@example.com", role, secret)

    return _make
