"""Seguridad de autenticación y tokens (API2, API3: mass assignment)."""

from __future__ import annotations

import base64
import json
import time
import uuid

import jwt
import pytest

from .conftest import body_without_request_id


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


class TestMassAssignment:
    @pytest.mark.parametrize("extra", [{"admin": True}, {"role": "admin"}, {"id": str(uuid.uuid4())}])
    def test_register_with_extra_field_is_422_and_creates_nothing(self, api, db_scalar, extra):
        username = f"m{uuid.uuid4().hex[:10]}"
        r = api.post(
            "/users/v1/register",
            {"username": username, "email": f"{username}@example.com", "password": "Contraseña-Larga-1", **extra},
        )
        assert r.status_code == 422
        assert db_scalar("SELECT count(*) FROM kotaro.users WHERE username = :u", u=username) == 0

    def test_422_does_not_echo_the_password(self, api):
        pw = f"Secreta-{uuid.uuid4().hex}"
        r = api.post("/users/v1/register", {"username": "x", "email": "no-email", "password": pw, "admin": True})
        assert r.status_code == 422
        assert pw not in r.get_data(as_text=True)

    def test_reserved_username(self, api):
        r = api.post("/users/v1/register", {"username": "_debug", "email": "d@example.com", "password": "x" * 12})
        assert r.status_code == 422

    def test_duplicate_username_or_email_same_generic_message(self, api, make_user):
        user = make_user()
        r1 = api.post("/users/v1/register",
                      {"username": user.username.upper(), "email": "otro@example.com", "password": "x" * 12})
        r2 = api.post("/users/v1/register",
                      {"username": f"z{uuid.uuid4().hex[:8]}", "email": user.email.upper(), "password": "x" * 12})
        assert r1.status_code == r2.status_code == 409
        assert body_without_request_id(r1) == body_without_request_id(r2)


class TestLoginEnumeration:
    def test_wrong_password_and_unknown_user_look_identical(self, api, make_user):
        user = make_user()
        r1 = api.login(user, "contraseña-incorrecta")
        r2 = api.post("/users/v1/login", {"username": "no_existe_nunca", "password": "contraseña-incorrecta"})
        assert r1.status_code == r2.status_code == 401
        assert body_without_request_id(r1) == body_without_request_id(r2) == {"error": "Credenciales inválidas"}

    def test_unknown_user_still_runs_argon2(self, api, make_user, monkeypatch):
        # El usuario inexistente se verifica contra DUMMY_HASH: mismo trabajo.
        import app.routes.auth as auth

        calls = []
        real = auth.verify_password
        monkeypatch.setattr(auth, "verify_password", lambda h, p: calls.append(h) or real(h, p))
        api.post("/users/v1/login", {"username": "no_existe_nunca", "password": "x"})
        assert calls == [auth.DUMMY_HASH]

    def test_oversized_password_is_rejected_before_hashing(self, api, make_user):
        assert api.login(make_user(), "x" * 129).status_code == 422


class TestAccessToken:
    def test_claims_and_lifetime(self, api, make_user, config):
        user = make_user()
        token = api.token(user)
        assert jwt.get_unverified_header(token)["alg"] == "HS256"
        claims = jwt.decode(token, config.jwt_secret, algorithms=["HS256"], audience="kotaro")
        assert claims["exp"] - claims["iat"] == 15 * 60
        assert claims["sub"] == str(user.id) and claims["type"] == "access" and claims["jti"]

    def test_missing_token(self, api):
        r = api.get("/me")
        assert r.status_code == 401
        assert r.headers["WWW-Authenticate"].startswith("Bearer")

    @pytest.mark.parametrize("header", ["Basic abc", "Bearer", "Bearer    ", "token"])
    def test_malformed_authorization_header(self, api, header):
        assert api.get("/me", headers={"Authorization": header}).status_code == 401

    def test_garbage_token(self, api):
        assert api.get("/me", token="abc.def.ghi").status_code == 401

    def test_signed_with_another_key(self, api, make_user, forge_token):
        token = forge_token(make_user().id, key="otra-clave-distinta-de-la-del-servidor-12345")
        assert api.get("/me", token=token).status_code == 401

    def test_alg_none(self, api, make_user):
        now = int(time.time())
        claims = {"iss": "kotaro-api", "aud": "kotaro", "sub": str(make_user().id), "type": "access",
                  "jti": str(uuid.uuid4()), "iat": now, "nbf": now, "exp": now + 900, "role": "admin"}
        token = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64(claims) + "."
        assert api.get("/me", token=token).status_code == 401

    # Firmar con HS512 es justamente el ataque; PyJWT avisa por la longitud de la clave.
    @pytest.mark.filterwarnings("ignore::jwt.warnings.InsecureKeyLengthWarning")
    def test_other_algorithm_with_the_real_key(self, api, make_user, forge_token):
        assert api.get("/me", token=forge_token(make_user().id, alg="HS512")).status_code == 401

    def test_expired(self, api, make_user, forge_token):
        token = forge_token(make_user().id, age=3600, ttl=60)
        assert api.get("/me", token=token).status_code == 401

    def test_wrong_audience(self, api, make_user, forge_token):
        assert api.get("/me", token=forge_token(make_user().id, aud="otra-api")).status_code == 401

    def test_refresh_token_cannot_be_used_as_access(self, api, make_user):
        tokens = api.tokens(make_user())
        assert api.get("/me", token=tokens["refresh_token"]).status_code == 401

    def test_non_uuid_subject(self, api, forge_token):
        assert api.get("/me", token=forge_token("no-es-un-uuid")).status_code == 401

    def test_token_of_deleted_user(self, api, make_user):
        admin, victim = make_user("admin"), make_user()
        token = api.token(victim)
        api.delete(f"/users/v1/{victim.username}", token=api.token(admin))
        assert api.get("/me", token=token).status_code == 401

    def test_role_claim_is_ignored(self, api, make_user, forge_token):
        # Un token válido que dice role=admin no da permisos de admin: el rol
        # se lee de la BD.
        user, other = make_user(), make_user()
        token = forge_token(user.id, role="admin")
        assert api.delete(f"/users/v1/{other.username}", token=token).status_code == 403

    def test_tokens_issued_before_password_change_are_rejected(self, api, make_user, forge_token,
                                                               owner_engine):
        from sqlalchemy import text

        user = make_user()
        # El usuario "cambió su contraseña" por última vez hace una hora.
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.users SET password_changed_at = now() - interval '1 hour' "
                              "WHERE id = :i"), {"i": user.id})
        old = forge_token(user.id, age=10)          # emitido hace 10 s
        assert api.get("/me", token=old).status_code == 200
        r = api.put(f"/users/v1/{user.username}/password",
                    {"current_password": user.password, "password": "Nueva-Contraseña-123"},
                    token=api.token(user))
        assert r.status_code == 204
        assert api.get("/me", token=old).status_code == 401


class TestRefreshTokens:
    def test_reuse_revokes_the_whole_family(self, api, make_user, db_scalar):
        user = make_user()
        first = api.tokens(user)["refresh_token"]
        second = api.post("/auth/refresh", {"refresh_token": first}).get_json()["refresh_token"]

        assert api.post("/auth/refresh", {"refresh_token": first}).status_code == 401   # reuso
        assert api.post("/auth/refresh", {"refresh_token": second}).status_code == 401  # familia revocada
        assert db_scalar(
            "SELECT count(*) FROM kotaro.security_events WHERE event_type = 'token_reuse' AND user_id = :u",
            u=user.id,
        ) == 1
        assert db_scalar(
            "SELECT count(*) FROM kotaro.refresh_tokens WHERE user_id = :u AND revoked_at IS NULL", u=user.id
        ) == 0

    def test_reuse_kills_the_attackers_access_token(self, api, make_user, db_scalar):
        # Riesgo R1 / lección L2 del simulacro SIM-2026-001: el atacante canjea
        # primero el refresh token robado y recibe una sesión válida.
        user = make_user()
        stolen = api.tokens(user)["refresh_token"]
        attacker = api.post("/auth/refresh", {"refresh_token": stolen}, ip="203.0.113.66").get_json()
        assert api.get("/me", token=attacker["auth_token"]).status_code == 200

        # La app de la víctima refresca con el mismo token: reuso detectado.
        assert api.post("/auth/refresh", {"refresh_token": stolen}).status_code == 401

        # Contención automática, sin intervención humana: el access token del
        # atacante deja de servir al instante (antes duraba hasta 15 min).
        assert api.get("/me", token=attacker["auth_token"]).status_code == 401
        assert api.get("/books/v1", token=attacker["auth_token"]).status_code == 401
        assert api.post("/auth/refresh", {"refresh_token": attacker["refresh_token"]}).status_code == 401

        detail = db_scalar("SELECT detail FROM kotaro.security_events WHERE event_type = 'token_reuse' "
                           "AND user_id = :u", u=user.id)
        assert detail["contained"] is True and detail["access_tokens"] == "invalidated"
        assert db_scalar("SELECT sessions_valid_after IS NOT NULL FROM kotaro.users WHERE id = :u", u=user.id)

    def test_reuse_cuts_every_session_of_the_account(self, api, make_user, db_scalar):
        # Quien robó un token pudo robar más: se cortan también las otras sesiones.
        user = make_user()
        laptop, phone = api.tokens(user), api.tokens(user)
        rotated = api.post("/auth/refresh", {"refresh_token": laptop["refresh_token"]})
        assert rotated.status_code == 200
        assert api.post("/auth/refresh", {"refresh_token": laptop["refresh_token"]}).status_code == 401

        assert api.get("/me", token=phone["auth_token"]).status_code == 401
        assert api.post("/auth/refresh", {"refresh_token": phone["refresh_token"]}).status_code == 401
        assert db_scalar("SELECT count(*) FROM kotaro.refresh_tokens "
                         "WHERE user_id = :u AND revoked_at IS NULL", u=user.id) == 0
        # 3 = el token reusado (ya usado, no revocado), su sucesor y el del teléfono.
        assert db_scalar("SELECT detail->>'refresh_revoked' FROM kotaro.security_events "
                         "WHERE event_type = 'token_reuse' AND user_id = :u", u=user.id) == "3"

    def test_victim_logs_in_again_after_containment(self, api, make_user):
        # No se bloquea la cuenta: el atacante solo tenía un token, no la contraseña.
        user = make_user()
        stolen = api.tokens(user)["refresh_token"]
        api.post("/auth/refresh", {"refresh_token": stolen})
        api.post("/auth/refresh", {"refresh_token": stolen})  # reuso
        time.sleep(1.05)  # iat tiene resolución de segundos (el corte usa "<=")
        assert api.get("/me", token=api.token(user)).status_code == 200

    def test_reuse_does_not_touch_other_users(self, api, make_user):
        victim, bystander = make_user(), make_user()
        other = api.token(bystander)
        stolen = api.tokens(victim)["refresh_token"]
        api.post("/auth/refresh", {"refresh_token": stolen})
        api.post("/auth/refresh", {"refresh_token": stolen})
        assert api.get("/me", token=other).status_code == 200

    def test_refresh_after_logout(self, api, make_user):
        refresh = api.tokens(make_user())["refresh_token"]
        api.post("/auth/logout", {"refresh_token": refresh})
        assert api.post("/auth/refresh", {"refresh_token": refresh}).status_code == 401

    def test_logout_requires_a_known_token(self, api, make_user, forge_token):
        user = make_user()
        fake = forge_token(user.id, type_="refresh", fam=str(uuid.uuid4()))
        assert api.post("/auth/logout", {"refresh_token": fake}).status_code == 401
        assert api.post("/auth/logout", {"refresh_token": "basura"}).status_code == 401

    def test_access_token_cannot_be_used_to_refresh(self, api, make_user):
        access = api.token(make_user())
        assert api.post("/auth/refresh", {"refresh_token": access}).status_code == 401

    def test_forged_refresh_unknown_to_the_db(self, api, make_user, forge_token):
        user = make_user()
        fake = forge_token(user.id, type_="refresh", fam=str(uuid.uuid4()))
        assert api.post("/auth/refresh", {"refresh_token": fake}).status_code == 401

    def test_expired_refresh(self, api, make_user, forge_token):
        fake = forge_token(make_user().id, type_="refresh", fam=str(uuid.uuid4()), age=3600, ttl=60)
        assert api.post("/auth/refresh", {"refresh_token": fake}).status_code == 401

    def test_password_change_revokes_refresh_tokens(self, api, make_user):
        user = make_user()
        tokens = api.tokens(user)
        api.put(f"/users/v1/{user.username}/password",
                {"current_password": user.password, "password": "Nueva-Contraseña-456"},
                token=tokens["auth_token"])
        assert api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]}).status_code == 401

    def test_extra_field_in_refresh_body(self, api):
        assert api.post("/auth/refresh", {"refresh_token": "x", "admin": True}).status_code == 422


class TestPasswordChange:
    def test_requires_current_password(self, api, make_user):
        user = make_user()
        r = api.put(f"/users/v1/{user.username}/password", {"password": "Nueva-Contraseña-789"},
                    token=api.token(user))
        assert r.status_code == 422

    def test_wrong_current_password_counts_as_failed_login(self, api, make_user, db_scalar):
        user = make_user()
        r = api.put(f"/users/v1/{user.username}/password",
                    {"current_password": "incorrecta-123", "password": "Nueva-Contraseña-789"},
                    token=api.token(user))
        assert r.status_code == 403
        assert db_scalar("SELECT failed_login_count FROM kotaro.users WHERE id = :i", i=user.id) == 1

    def test_weak_new_password(self, api, make_user):
        user = make_user()
        r = api.put(f"/users/v1/{user.username}/password",
                    {"current_password": user.password, "password": "corta"}, token=api.token(user))
        assert r.status_code == 422
