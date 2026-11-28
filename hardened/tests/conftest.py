"""Fixtures compartidas de las pruebas (paso 2.15).

Las pruebas corren contra una BD PostgreSQL real (servicio db-test),
inicializada con el mismo 01_init.sql que la de producción: así se prueban
también RLS, triggers, funciones y permisos por columna.

- La app se conecta como kotaro_app, igual que en producción.
- Los datos de prueba se crean como kotaro_owner (como el seed).
- Cada prueba usa usuarios con nombres únicos: no hace falta limpiar la BD
  entre pruebas (y la bitácora, de solo inserción, no se podría limpiar).
- El almacenamiento del rate limiter se reinicia antes de cada prueba.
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
from app.security.ratelimit import limiter
from app.security.tokens import ALGORITHM, AUDIENCE, ISSUER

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
    yield engine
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

    def login(self, user: UserInfo, password: str | None = None, **kw):
        return self.post(
            "/users/v1/login",
            {"username": user.username, "password": password or user.password},
            **kw,
        )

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
def make_user(owner_engine):
    """Crea un usuario como kotaro_owner (el único que puede fijar el rol)."""

    def _make(role: str = "user", password: str | None = None) -> UserInfo:
        username = f"u{uuid.uuid4().hex[:12]}"
        password = password or f"Pw-{uuid.uuid4().hex}"
        email = f"{username}@example.com"
        with owner_engine.begin() as conn:
            user_id = conn.execute(
                text(
                    "INSERT INTO kotaro.users (username, email, password_hash, role) "
                    "VALUES (:u, :e, :h, CAST(:r AS kotaro.user_role)) RETURNING id"
                ),
                {"u": username, "e": email, "h": _fast_hasher.hash(password), "r": role},
            ).scalar_one()
        return UserInfo(user_id, username, password, email, role)

    return _make


@pytest.fixture
def make_book(owner_engine):
    def _make(owner: UserInfo, title: str | None = None, secret: str | None = None) -> dict:
        title = title or f"libro-{uuid.uuid4().hex[:8]}"
        secret = secret or f"secreto-{uuid.uuid4().hex}"
        with owner_engine.begin() as conn:
            conn.execute(
                text("INSERT INTO kotaro.books (owner_id, title, secret) VALUES (:o, :t, :s)"),
                {"o": owner.id, "t": title, "s": secret},
            )
        return {"title": title, "secret": secret}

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

    def _forge(sub, *, key=None, alg=ALGORITHM, type_="access", age=0, ttl=900, **extra):
        now = datetime.now(timezone.utc) - timedelta(seconds=age)
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(sub),
            "type": type_,
            "jti": str(uuid.uuid4()),
            "role": "user",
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
