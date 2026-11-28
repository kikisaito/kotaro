"""Segundo factor (TOTP), obligatorio para administradores.

ISO 27002 8.2 (accesos privilegiados) y 8.5 (autenticación segura); OWASP
ASVS V2.8 (autenticadores de un solo uso). Basado en la ADR-018 de hindama,
con una mejora: aquí la API sabe si la SESIÓN usó el segundo factor (amr).
"""

from __future__ import annotations

import uuid

import jwt
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.security import crypto, totp

from .conftest import Api, totp_now


# --------------------------------------------------------------------------
# Unidades: TOTP y cifrado
# --------------------------------------------------------------------------

class TestTotpRfc6238:
    # Vectores del apéndice B del RFC 6238 (SHA-1). El RFC da 8 dígitos; con 6
    # son los 6 últimos.
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890" en base32

    @pytest.mark.parametrize("t,expected", [
        (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
        (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
    ])
    def test_vectors(self, t, expected):
        assert totp.code_at(self.SECRET, t // 30, digits=8) == expected
        assert totp.code_at(self.SECRET, t // 30) == expected[-6:]

    def test_window_and_replay(self):
        now = 1_700_000_000
        step = totp.current_step(now)
        code = totp.code_at(self.SECRET, step)
        assert totp.verify(self.SECRET, code, now=now) == step
        assert totp.verify(self.SECRET, code, now=now + 30) == step       # reloj 30 s adelantado
        assert totp.verify(self.SECRET, code, now=now + 90) is None        # demasiado tarde
        assert totp.verify(self.SECRET, code, after_step=step, now=now) is None  # repetición

    @pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 456", None])
    def test_malformed_codes(self, bad):
        assert totp.verify(self.SECRET, bad) is None

    def test_provisioning_uri(self):
        uri = totp.provisioning_uri(self.SECRET, "alice")
        assert uri.startswith("otpauth://totp/kotaro%3Aalice?secret=") and "issuer=kotaro" in uri


class TestCrypto:
    KEY = b"k" * 32

    def test_roundtrip_and_random_nonce(self):
        rid = uuid.uuid4()
        a = crypto.encrypt("secreto", purpose="totp", row_id=rid, key=self.KEY)
        b = crypto.encrypt("secreto", purpose="totp", row_id=rid, key=self.KEY)
        assert a != b and a[0] == crypto.KEY_VERSION and b"secreto" not in a
        assert crypto.decrypt(a, purpose="totp", row_id=rid, key=self.KEY) == "secreto"

    @pytest.mark.parametrize("change", ["other_row", "other_purpose", "other_key", "tamper", "version", "short"])
    def test_tampering_and_misuse_fail(self, change):
        rid = uuid.uuid4()
        blob = crypto.encrypt("secreto", purpose="totp", row_id=rid, key=self.KEY)
        kwargs = {"purpose": "totp", "row_id": rid, "key": self.KEY}
        if change == "other_row":
            kwargs["row_id"] = uuid.uuid4()                 # copiado a otra fila
        elif change == "other_purpose":
            kwargs["purpose"] = "totp_pending"              # copiado a otro campo
        elif change == "other_key":
            kwargs["key"] = b"x" * 32
        elif change == "tamper":
            blob = blob[:-1] + bytes([blob[-1] ^ 1])
        elif change == "version":
            blob = bytes([2]) + blob[1:]                    # versión alterada (va en la AAD)
        elif change == "short":
            blob = blob[:10]
        with pytest.raises(crypto.DecryptionError):
            crypto.decrypt(blob, **kwargs)


# --------------------------------------------------------------------------
# Alta, activación, login y baja
# --------------------------------------------------------------------------

def _enroll(api, user, token):
    r = api.post("/mfa/setup", token=token)
    assert r.status_code == 200, r.get_json()
    secret = r.get_json()["secret"]
    code = totp.code_at(secret, totp.current_step())
    r = api.post("/mfa/activate", {"code": code}, token=token)
    assert r.status_code == 200, r.get_json()
    user.totp_secret = secret
    return secret


class TestEnrollment:
    def test_full_flow(self, api, make_user, db_scalar):
        user = make_user()
        token = api.token(user)
        assert api.get("/me", token=token).get_json()["data"]["mfa_enabled"] is False

        r = api.post("/mfa/setup", token=token)
        body = r.get_json()
        assert r.status_code == 200 and body["otpauth_uri"].startswith("otpauth://totp/")
        # Pendiente y cifrado: el secreto no está en claro en la BD.
        stored = db_scalar("SELECT totp_pending FROM kotaro.users WHERE id = :i", i=user.id)
        assert stored and body["secret"].encode() not in bytes(stored)
        assert db_scalar("SELECT mfa_enabled_at FROM kotaro.users WHERE id = :i", i=user.id) is None

        code = totp.code_at(body["secret"], totp.current_step())
        assert api.post("/mfa/activate", {"code": code}, token=token).status_code == 200
        assert db_scalar("SELECT mfa_enabled_at IS NOT NULL FROM kotaro.users WHERE id = :i", i=user.id)
        assert db_scalar("SELECT totp_pending IS NULL FROM kotaro.users WHERE id = :i", i=user.id)
        assert db_scalar("SELECT count(*) FROM kotaro.security_events "
                         "WHERE event_type = 'mfa_enabled' AND user_id = :i", i=user.id) == 1

    def test_activation_closes_previous_sessions(self, api, make_user):
        user = make_user()
        tokens = api.tokens(user)
        _enroll(api, user, tokens["auth_token"])
        assert api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]}).status_code == 401

    def test_wrong_activation_code(self, api, make_user, db_scalar):
        user = make_user()
        token = api.token(user)
        api.post("/mfa/setup", token=token)
        r = api.post("/mfa/activate", {"code": "000000"}, token=token)
        assert r.status_code == 403
        assert db_scalar("SELECT failed_login_count FROM kotaro.users WHERE id = :i", i=user.id) == 1
        assert db_scalar("SELECT mfa_enabled_at FROM kotaro.users WHERE id = :i", i=user.id) is None

    def test_activate_without_setup_and_double_setup(self, api, make_user):
        user = make_user()
        token = api.token(user)
        assert api.post("/mfa/activate", {"code": "123456"}, token=token).status_code == 409
        _enroll(api, user, token)
        fresh = api.token(user)
        assert api.post("/mfa/setup", token=fresh).status_code == 409

    @pytest.mark.parametrize("body", [{"code": "12345"}, {"code": 123456}, {"code": "123456", "x": 1}, {}])
    def test_activate_validation(self, api, make_user, body):
        user = make_user()
        token = api.token(user)
        api.post("/mfa/setup", token=token)
        assert api.post("/mfa/activate", body, token=token).status_code == 422


class TestLoginWithMfa:
    def test_password_alone_is_not_enough(self, api, make_user):
        user = make_user(mfa=True)
        r = api.post("/users/v1/login", {"username": user.username, "password": user.password})
        assert r.status_code == 401 and r.get_json()["mfa_required"] is True

    def test_valid_code_gives_otp_session(self, api, make_user, config):
        user = make_user(mfa=True)
        token = api.token(user)
        claims = jwt.decode(token, config.jwt_secret, algorithms=["HS256"], audience="kotaro")
        assert claims["amr"] == ["pwd", "otp"]

    def test_wrong_code_counts_as_failure(self, api, make_user, db_scalar):
        user = make_user(mfa=True)
        r = api.login(user, totp_code="000000")
        assert r.status_code == 401 and r.get_json()["mfa_required"] is True
        assert db_scalar("SELECT failed_login_count FROM kotaro.users WHERE id = :i", i=user.id) == 1

    def test_code_cannot_be_reused(self, client, make_user):
        user = make_user(mfa=True)
        code = totp_now(user)
        assert Api(client).login(user, totp_code=code).status_code == 200
        r = Api(client).login(user, totp_code=code)                    # mismo código, otra IP
        assert r.status_code == 401

    def test_guessing_codes_locks_the_account(self, client, make_user):
        user = make_user(mfa=True)
        codes = [Api(client).login(user, totp_code=f"{n:06d}").status_code for n in range(6)]
        assert codes[:5] == [401] * 5 and codes[5] == 429

    def test_wrong_password_with_mfa_looks_like_any_failure(self, api, make_user):
        user = make_user(mfa=True)
        r = api.login(user, password="incorrecta-123", totp_code=totp_now(user))
        assert r.status_code == 401 and r.get_json() == {
            "error": "Credenciales inválidas", "request_id": r.get_json()["request_id"]}

    def test_refresh_keeps_the_otp_session(self, api, make_user, config):
        user = make_user(mfa=True)
        refresh = api.tokens(user)["refresh_token"]
        new = api.post("/auth/refresh", {"refresh_token": refresh}).get_json()["auth_token"]
        assert jwt.decode(new, config.jwt_secret, algorithms=["HS256"], audience="kotaro")["amr"] == ["pwd", "otp"]

    def test_parallel_reuse_of_the_same_code(self, client, make_user):
        from .test_unexpected import _parallel

        user = make_user(mfa=True)
        code = totp_now(user)
        codes = _parallel(lambda i: Api(client).login(user, totp_code=code).status_code, n=6)
        assert codes.count(200) == 1, codes


class TestDisable:
    def test_user_can_disable_with_code_and_password(self, api, make_user, db_scalar):
        user = make_user(mfa=True)
        token = api.token(user)
        with Api.owner_engine.begin() as conn:          # permite otro código en los mismos 30 s
            conn.execute(text("UPDATE kotaro.users SET totp_last_step = 0 WHERE id = :i"), {"i": user.id})
        r = api.post("/mfa/disable", {"code": totp_now(user), "current_password": user.password}, token=token)
        assert r.status_code == 200
        assert db_scalar("SELECT totp_secret IS NULL AND mfa_enabled_at IS NULL "
                         "FROM kotaro.users WHERE id = :i", i=user.id)

    def test_wrong_password_or_code(self, api, make_user):
        user = make_user(mfa=True)
        token = api.token(user)
        assert api.post("/mfa/disable", {"code": totp_now(user), "current_password": "mala-123"},
                        token=token).status_code == 403
        assert api.post("/mfa/disable", {"code": "000000", "current_password": user.password},
                        token=token).status_code == 403

    def test_admin_cannot_disable(self, api, make_user):
        admin = make_user("admin")
        r = api.post("/mfa/disable", {"code": totp_now(admin), "current_password": admin.password},
                     token=api.token(admin))
        assert r.status_code == 403

    def test_disable_when_not_enabled(self, api, make_user):
        user = make_user()
        assert api.post("/mfa/disable", {"code": "123456", "current_password": user.password},
                        token=api.token(user)).status_code == 409


# --------------------------------------------------------------------------
# Administradores
# --------------------------------------------------------------------------

class TestAdminRequiresMfa:
    def test_admin_with_otp_session_works(self, api, make_user):
        admin, victim = make_user("admin"), make_user()
        assert api.delete(f"/users/v1/{victim.username}", token=api.token(admin)).status_code == 200

    def test_admin_token_without_otp_is_refused(self, api, make_user, forge_token):
        # Un token válido de admin pero de una sesión sin segundo factor (p. ej.
        # robado de un login con solo contraseña) no da funciones de admin.
        admin, victim = make_user("admin"), make_user()
        token = forge_token(admin.id, role="admin", amr=("pwd",))
        for r in (api.delete(f"/users/v1/{victim.username}", token=token),
                  api.get(f"/users/v1/{victim.username}", token=token)):
            assert r.status_code == 403
        assert api.delete(f"/users/v1/{victim.username}", token=token).get_json()["mfa_required"] is True

    def test_admin_password_alone_cannot_log_in(self, api, make_user):
        admin = make_user("admin")
        r = api.post("/users/v1/login", {"username": admin.username, "password": admin.password})
        assert r.status_code == 401 and r.get_json()["mfa_required"] is True

    def test_user_with_otp_claim_is_still_not_admin(self, api, make_user, forge_token):
        user, victim = make_user(mfa=True), make_user()
        token = forge_token(user.id, role="admin", amr=("pwd", "otp"))
        assert api.delete(f"/users/v1/{victim.username}", token=token).status_code == 403

    @pytest.mark.parametrize("amr", [["pwd", "magic"], "otp", [{"x": 1}], []])
    def test_bad_amr_claim_is_401(self, api, make_user, forge_token, amr):
        assert api.get("/me", token=forge_token(make_user().id, amr=amr)).status_code == 401


class TestDatabaseEnforcesAdminMfa:
    def test_owner_cannot_create_admin_without_mfa(self, owner_engine):
        with pytest.raises(DBAPIError, match="MFA"):
            with owner_engine.begin() as conn:
                conn.execute(text("INSERT INTO kotaro.users (username, email, password_hash, role) "
                                  "VALUES ('adm_sin_mfa', 'a@example.com', '$argon2id$' || repeat('x', 80), 'admin')"))

    def test_owner_cannot_promote_user_without_mfa(self, owner_engine, make_user):
        user = make_user()
        with pytest.raises(DBAPIError, match="MFA"):
            with owner_engine.begin() as conn:
                conn.execute(text("UPDATE kotaro.users SET role = 'admin' WHERE id = :i"), {"i": user.id})

    def test_owner_cannot_remove_admin_mfa(self, owner_engine, make_user):
        admin = make_user("admin")
        with pytest.raises(DBAPIError, match="MFA|mfa_consistent"):
            with owner_engine.begin() as conn:
                conn.execute(text("UPDATE kotaro.users SET totp_secret = NULL, mfa_enabled_at = NULL "
                                  "WHERE id = :i"), {"i": admin.id})

    def test_secret_and_flag_must_be_consistent(self, owner_engine, make_user):
        user = make_user()
        with pytest.raises(DBAPIError, match="users_mfa_consistent_ck"):
            with owner_engine.begin() as conn:
                conn.execute(text("UPDATE kotaro.users SET mfa_enabled_at = now() WHERE id = :i"),
                             {"i": user.id})

    def test_app_cannot_write_role_even_with_mfa(self, app_engine, make_user):
        user = make_user(mfa=True)
        with pytest.raises(DBAPIError, match="permission denied"):
            with app_engine.begin() as conn:
                conn.execute(text("UPDATE kotaro.users SET role = 'admin' WHERE id = :i"), {"i": user.id})

    def test_secret_is_stored_encrypted(self, make_user, db_scalar):
        user = make_user(mfa=True)
        stored = bytes(db_scalar("SELECT totp_secret FROM kotaro.users WHERE id = :i", i=user.id))
        assert user.totp_secret.encode() not in stored and stored[0] == crypto.KEY_VERSION
