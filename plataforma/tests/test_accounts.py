"""Fase 2: cuentas de la plataforma (registro, sesión, perfil, términos, MFA y baja).

Las mismas garantías que el laboratorio, ahora con el contrato de la
plataforma y errores application/problem+json (RFC 9457).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import text

from app.security import totp

from .conftest import totp_now


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    assert r.mimetype == "application/problem+json"
    body = r.get_json()
    assert body["status"] == status and body["request_id"] and body["title"]
    if code:
        assert body["code"] == code, body
    return body


# --- Registro ---------------------------------------------------------------------

class TestRegister:
    def _new(self):
        name = f"r{uuid.uuid4().hex[:12]}"
        return {"username": name, "email": f"{name}@example.com", "password": "Una-Contraseña-Larga-1"}

    def test_register_creates_an_analyst(self, api):
        r = api.post("/auth/register", self._new())
        assert r.status_code == 201
        body = r.get_json()
        assert body["role"] == "analyst" and body["mfa_enabled"] is False
        assert body["terms"]["accepted"] is False and body["terms"]["current_version"]
        assert not {"password", "password_hash", "totp_secret"} & set(body)

    def test_cannot_choose_the_role(self, api):
        _problem(api.post("/auth/register", {**self._new(), "role": "admin"}), 422, "validation_error")

    def test_duplicates_get_a_generic_message(self, api):
        data = self._new()
        api.post("/auth/register", data)
        other = {**self._new(), "email": data["email"].upper()}  # citext: mismo email
        body = _problem(api.post("/auth/register", other), 409, "registration_failed")
        assert "email" not in body["title"].lower()

    def test_weak_password_is_rejected_without_echoing_it(self, api):
        body = _problem(api.post("/auth/register", {**self._new(), "password": "corta"}), 422)
        assert body["errors"][0]["field"] == "password"
        assert "corta" not in str(body)


# --- Sesión -----------------------------------------------------------------------------

class TestLogin:
    def test_login_returns_a_token_pair(self, api, make_account):
        tokens = api.tokens(make_account())
        assert tokens["token_type"] == "Bearer" and tokens["expires_in"] == 900
        assert tokens["access_token"] and tokens["refresh_token"]

    def test_wrong_password_and_unknown_user_look_identical(self, api, make_account):
        user = make_account()
        a = _problem(api.login(user, password="incorrecta-1234"), 401, "invalid_credentials")
        b = _problem(api.post("/auth/login", {"username": "no_existe_nunca", "password": "x"}), 401,
                     "invalid_credentials")
        assert a["title"] == b["title"]

    def test_account_locks_after_five_failures(self, app, client, make_account):
        from app.security.ratelimit import limiter

        from .conftest import Api
        user = make_account()
        for i in range(5):  # cada intento desde otra IP: el bloqueo es de la cuenta
            Api(client).login(user, password=f"incorrecta-{i}")
        with app.app_context():
            limiter.reset()  # se aísla el bloqueo de cuenta del límite por username
        r = Api(client).login(user)  # incluso con la contraseña correcta
        _problem(r, 429, "account_locked")
        assert int(r.headers["Retry-After"]) > 0

    def test_username_rate_limit_applies_across_ips(self, client, make_account):
        from .conftest import Api
        user = make_account()
        codes = [Api(client).post("/auth/login", {"username": user.username, "password": "x"}).status_code
                 for _ in range(7)]
        assert 429 in codes

    def test_mfa_account_needs_the_code(self, api, make_account):
        user = make_account(mfa=True)
        r = api.post("/auth/login", {"username": user.username, "password": user.password})
        assert _problem(r, 401, "mfa_required")["mfa_required"] is True
        claims = jwt.decode(api.token(user), options={"verify_signature": False})
        assert claims["amr"] == ["pwd", "otp"]

    def test_wrong_mfa_code_counts_as_a_failure(self, api, make_account, owner_engine):
        user = make_account(mfa=True)
        _problem(api.login(user, totp_code="000000"), 401, "mfa_invalid")
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT failed_login_count FROM platform.users WHERE id = :i"),
                             {"i": user.id}).scalar_one() == 1


class TestTokens:
    def test_me_requires_a_token(self, api):
        r = api.get("/me")
        _problem(r, 401, "unauthenticated")
        assert r.headers["WWW-Authenticate"].startswith("Bearer")

    @pytest.mark.parametrize("claims", [
        {"iss": "kotaro-api", "aud": "kotaro"},          # un token "del laboratorio"
        {"type": "refresh"},                                # refresh usado como access
        {"exp": datetime.now(timezone.utc) - timedelta(minutes=5)},
    ])
    def test_foreign_or_wrong_tokens_are_rejected(self, api, make_account, config, claims):
        user = make_account()
        now = datetime.now(timezone.utc)
        base = {"iss": "kotaro-platform", "aud": "kotaro-platform", "sub": str(user.id), "type": "access",
                "jti": str(uuid.uuid4()), "iat": now, "nbf": now, "exp": now + timedelta(minutes=5),
                "amr": ["pwd"]}
        token = jwt.encode({**base, **claims}, config.jwt_secret, algorithm="HS256")
        _problem(api.get("/me", token=token), 401)

    def test_alg_none_is_rejected(self, api, make_account):
        user = make_account()
        token = jwt.encode({"sub": str(user.id), "type": "access"}, key=None, algorithm="none")
        _problem(api.get("/me", token=token), 401)

    def test_refresh_rotates_and_reuse_kills_every_session(self, api, make_account):
        user = make_account()
        first = api.tokens(user)
        stolen = first["refresh_token"]
        attacker = api.post("/auth/refresh", {"refresh_token": stolen}).get_json()
        assert api.get("/me", token=attacker["access_token"]).status_code == 200
        _problem(api.post("/auth/refresh", {"refresh_token": stolen}), 401)  # reuso
        assert api.get("/me", token=attacker["access_token"]).status_code == 401  # contención automática
        assert api.get("/me", token=first["access_token"]).status_code == 401

    def test_logout_revokes_the_session(self, api, make_account):
        tokens = api.tokens(make_account())
        assert api.post("/auth/logout", {"refresh_token": tokens["refresh_token"]}).status_code == 204
        _problem(api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]}), 401)


# --- Perfil y términos -----------------------------------------------------------------------

class TestProfile:
    def test_me_shows_only_safe_fields(self, api, make_account):
        user = make_account()
        body = api.get("/me", token=api.token(user)).get_json()
        assert body["username"] == user.username and body["terms"]["accepted"] is True
        assert set(body) == {"id", "username", "email", "role", "mfa_enabled", "created_at", "terms"}

    def test_change_email_and_conflict(self, api, make_account):
        a, b = make_account(), make_account()
        token = api.token(a)
        r = api.patch("/me", {"email": "nuevo-" + a.email}, token=token)
        assert r.status_code == 200 and r.get_json()["email"] == "nuevo-" + a.email
        _problem(api.patch("/me", {"email": b.email}, token=token), 409, "email_unavailable")

    def test_change_password_cuts_old_sessions(self, api, make_account):
        user = make_account()
        token = api.token(user)
        _problem(api.put("/me/password", {"current_password": "incorrecta", "password": "Nueva-Contraseña-123"},
                         token=token), 403, "wrong_password")
        r = api.put("/me/password", {"current_password": user.password, "password": "Nueva-Contraseña-123"},
                    token=token)
        assert r.status_code == 204
        assert api.get("/me", token=token).status_code == 401
        new = api.login(user, password="Nueva-Contraseña-123").get_json()["access_token"]
        assert api.get("/me", token=new).status_code == 200  # sin ventana de un segundo

    def test_terms_must_be_the_current_version(self, api, make_account, config, owner_engine):
        user = make_account(terms=False)
        token = api.token(user)
        assert api.get("/me", token=token).get_json()["terms"]["accepted"] is False
        body = _problem(api.post("/me/terms", {"version": "1999-01-01"}, token=token), 409, "terms_outdated")
        assert body["current_version"] == config.terms_version
        r = api.post("/me/terms", {"version": config.terms_version}, token=token)
        assert r.status_code == 200 and r.get_json()["terms"]["accepted"] is True


# --- Baja de cuenta ---------------------------------------------------------------------------------

class TestDeleteAccount:
    def _delete(self, api, user, token, **over):
        body = {"current_password": user.password, "confirm_username": user.username, **over}
        return api.delete("/me", json=body, token=token)

    def test_requires_written_confirmation_and_password(self, api, make_account):
        user = make_account()
        token = api.token(user)
        _problem(self._delete(api, user, token, confirm_username="otro"), 422, "confirmation_mismatch")
        _problem(self._delete(api, user, token, current_password="incorrecta"), 403, "wrong_password")

    def test_refused_while_a_run_is_active(self, api, make_account, owner_engine):
        user = make_account()
        with owner_engine.begin() as c:
            pid = c.execute(text("INSERT INTO platform.projects (owner_id, name, base_url, host, verification_code) "
                                 "VALUES (:o, 'x', 'https://x.example.com', 'x.example.com', :c) RETURNING id"),
                            {"o": user.id, "c": uuid.uuid4().hex}).scalar_one()
            c.execute(text("INSERT INTO platform.runs (project_id, created_by, config) VALUES (:p, :o, '{}')"),
                      {"p": pid, "o": user.id})
        _problem(self._delete(api, user, api.token(user)), 409, "active_runs")

    def test_deletes_the_account_and_leaves_an_anonymous_trace(self, api, make_account, owner_engine):
        user = make_account()
        assert self._delete(api, user, api.token(user)).status_code == 204
        _problem(api.login(user), 401, "invalid_credentials")
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM platform.users WHERE id = :i"), {"i": user.id}).scalar_one() == 0
            assert c.execute(text("SELECT count(*) FROM platform.security_events WHERE event_type = 'account_deleted' "
                                  "AND user_id = :i"), {"i": user.id}).scalar_one() == 1


# --- Segundo factor -------------------------------------------------------------------------------

class TestMfa:
    def test_setup_activate_and_login_with_the_code(self, api, make_account, owner_engine):
        user = make_account()
        token = api.token(user)
        secret = api.post("/mfa/setup", token=token).get_json()["secret"]
        code = totp.code_at(secret, totp.current_step())
        assert api.post("/mfa/activate", {"code": code}, token=token).status_code == 200
        # Activar cierra las sesiones que no usaron el segundo factor.
        assert api.get("/me", token=token).status_code == 401
        user.totp_secret = secret  # Api.login reinicia el último paso usado (anti-repetición aparte)
        new_token = api.token(user)
        assert api.get("/me", token=new_token).status_code == 200  # el corte no deja fuera la sesión nueva

    def test_admin_cannot_disable_mfa(self, api, make_account):
        admin = make_account(role="admin")
        token = api.token(admin)
        r = api.post("/mfa/disable", {"code": totp_now(admin), "current_password": admin.password}, token=token)
        _problem(r, 403, "admin_requires_mfa")

    def test_disable_needs_code_and_password(self, api, make_account):
        user = make_account(mfa=True)
        token = api.token(user)
        r = api.post("/mfa/disable", {"code": "000000", "current_password": user.password}, token=token)
        _problem(r, 403, "mfa_invalid")


# --- Formato de errores ------------------------------------------------------------------------------

@pytest.mark.parametrize("method, path, status", [("GET", "/no-existe", 404), ("POST", "/me", 405)])
def test_errors_are_problem_json(api, method, path, status):
    _problem(api.request(method, path), status)


def test_non_json_body_is_415(api):
    _problem(api.request("POST", "/auth/login", data="username=x", content_type="text/plain"), 415)
