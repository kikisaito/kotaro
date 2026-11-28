"""Pruebas unitarias: configuración, contraseñas y tokens."""

from __future__ import annotations

import pytest

from app.config import Config, ConfigError
from app.security.passwords import check_needs_rehash, hash_password, verify_password

BASE_ENV = {
    "DB_HOST": "db", "DB_NAME": "kotaro", "DB_USER": "kotaro_app", "DB_PASSWORD": "x" * 20,
    "JWT_SECRET": "s" * 40,
}


@pytest.fixture
def env(monkeypatch):
    for k in ("CORS_ORIGINS", "JWT_ACCESS_MINUTES", "JWT_REFRESH_DAYS", "LOGIN_RATE_LIMIT",
              "GLOBAL_RATE_LIMIT", "DB_PORT"):
        monkeypatch.delenv(k, raising=False)
    for k, v in BASE_ENV.items():
        monkeypatch.setenv(k, v)
    return monkeypatch


class TestConfig:
    def test_valid(self, env):
        cfg = Config.from_env()
        assert cfg.jwt_access_minutes == 15 and cfg.login_rate_limit == "5 per minute"

    def test_missing_jwt_secret(self, env):
        env.delenv("JWT_SECRET")
        with pytest.raises(ConfigError, match="JWT_SECRET"):
            Config.from_env()

    def test_short_jwt_secret(self, env):
        env.setenv("JWT_SECRET", "corto")
        with pytest.raises(ConfigError, match="32"):
            Config.from_env()

    def test_wildcard_cors(self, env):
        env.setenv("CORS_ORIGINS", "https://a.com, *")
        with pytest.raises(ConfigError, match="CORS"):
            Config.from_env()

    @pytest.mark.parametrize("name,value", [("JWT_ACCESS_MINUTES", "0"), ("JWT_REFRESH_DAYS", "31"),
                                            ("JWT_ACCESS_MINUTES", "abc"), ("DB_PORT", "70000")])
    def test_out_of_range_numbers(self, env, name, value):
        env.setenv(name, value)
        with pytest.raises(ConfigError, match=name):
            Config.from_env()

    def test_bad_rate_limit(self, env):
        env.setenv("LOGIN_RATE_LIMIT", "muchos por minuto")
        with pytest.raises(ConfigError, match="LOGIN_RATE_LIMIT"):
            Config.from_env()

    def test_missing_db_password(self, env):
        env.delenv("DB_PASSWORD")
        with pytest.raises(ConfigError, match="DB_PASSWORD"):
            Config.from_env()


class TestPasswords:
    def test_argon2id_roundtrip(self):
        h = hash_password("una-contraseña-larga")
        assert h.startswith("$argon2id$")
        assert verify_password(h, "una-contraseña-larga")
        assert not verify_password(h, "otra")
        assert not check_needs_rehash(h)

    @pytest.mark.parametrize("bad_hash", ["", "texto-plano", "$argon2id$roto"])
    def test_broken_hash_never_raises(self, bad_hash):
        assert verify_password(bad_hash, "x") is False


class TestTokens:
    def test_decode_rejects_wrong_type(self, app, make_user):
        from app.security.tokens import ACCESS, REFRESH, TokenError, decode, issue_access

        with app.app_context():
            token = issue_access(make_user().id, "user")
            assert decode(token, ACCESS)["type"] == ACCESS
            with pytest.raises(TokenError, match="wrong_type"):
                decode(token, REFRESH)

    def test_refresh_token_hash_is_sha256_hex(self, app, make_user):
        from app.security.tokens import issue_refresh, token_hash

        with app.app_context():
            issued = issue_refresh(make_user().id)
        assert issued.token_hash == token_hash(issued.token)
        assert len(issued.token_hash) == 64 and int(issued.token_hash, 16) >= 0
