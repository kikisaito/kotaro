"""Rate limiting, bloqueo de login, validación, cabeceras, CORS y errores
(API4, API8)."""

from __future__ import annotations

import json
import logging

from .conftest import Api, body_without_request_id, new_ip


class TestLoginBruteForce:
    def test_429_from_the_sixth_attempt_same_ip(self, api, make_user):
        user = make_user()
        codes = [api.login(user, f"mala-{i}").status_code for i in range(10)]
        assert codes == [401] * 5 + [429] * 5

    def test_account_locks_even_if_the_attacker_changes_ip(self, client, make_user, db_scalar):
        user = make_user()
        codes = [Api(client).login(user, "mala").status_code for _ in range(5)]
        assert codes == [401] * 5
        assert db_scalar("SELECT locked_until > now() FROM kotaro.users WHERE id = :i", i=user.id)
        # Contraseña correcta, desde otra IP: sigue bloqueada.
        r = Api(client).login(user)
        assert r.status_code == 429
        assert int(r.headers["Retry-After"]) > 0

    def test_db_lock_alone_returns_429_with_correct_password(self, api, make_user, owner_engine):
        from sqlalchemy import text

        user = make_user()
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.users SET locked_until = now() + interval '1 minute' WHERE id = :i"),
                         {"i": user.id})
        r = api.login(user)
        assert r.status_code == 429 and "Retry-After" in r.headers

    def test_lock_and_rate_limit_responses_look_the_same(self, client, make_user, owner_engine):
        from sqlalchemy import text

        locked = make_user()
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.users SET locked_until = now() + interval '1 minute' WHERE id = :i"),
                         {"i": locked.id})
        r_lock = Api(client).login(locked)

        same_ip = Api(client)
        for i in range(5):
            same_ip.post("/users/v1/login", {"username": f"nadie{i}", "password": "x"})
        r_rate = same_ip.post("/users/v1/login", {"username": "nadie9", "password": "x"})

        assert r_lock.status_code == r_rate.status_code == 429
        assert body_without_request_id(r_lock) == body_without_request_id(r_rate)

    def test_unknown_usernames_are_limited_too(self, client):
        codes = [Api(client).post("/users/v1/login", {"username": "fantasma_x", "password": "x"}).status_code
                 for _ in range(6)]
        assert codes == [401] * 5 + [429]

    def test_successful_login_resets_the_counter(self, api, make_user, db_scalar):
        user = make_user()
        for _ in range(3):
            Api(api.client).login(user, "mala")
        assert Api(api.client).login(user).status_code == 200
        assert db_scalar("SELECT failed_login_count FROM kotaro.users WHERE id = :i", i=user.id) == 0

    def test_rate_limit_is_logged(self, api, make_user, db_scalar):
        before = db_scalar("SELECT count(*) FROM kotaro.security_events WHERE event_type = 'rate_limited'")
        user = make_user()
        for i in range(6):
            api.login(user, f"mala-{i}")
        after = db_scalar("SELECT count(*) FROM kotaro.security_events WHERE event_type = 'rate_limited'")
        assert after > before


class TestGlobalLimit:
    def test_100_per_minute_per_user_even_across_ips(self, client, make_user):
        user = make_user()
        token = Api(client).token(user)
        codes = [Api(client).get("/me", token=token).status_code for _ in range(101)]
        assert codes[:100] == [200] * 100
        assert codes[100] == 429

    def test_health_is_not_limited(self, api):
        assert all(api.get("/health").status_code == 200 for _ in range(120))


class TestValidation:
    def test_1mb_body_is_413(self, api):
        r = api.post("/users/v1/register", data=json.dumps({"username": "a" * 1024 * 1024}),
                     headers={"Content-Type": "application/json"})
        assert r.status_code == 413

    def test_page_size_out_of_range(self, api, make_user):
        token = api.token(make_user())
        for q in ("size=10000", "size=0", "page=0", "page=abc", "size=51", "foo=1", "page=1&page=2"):
            assert api.get(f"/books/v1?{q}", token=token).status_code == 422, q

    def test_unknown_field_is_422(self, api, make_user):
        r = api.post("/books/v1", {"book_title": "t", "secret": "s", "x": 1}, token=api.token(make_user()))
        assert r.status_code == 422

    def test_422_lists_field_and_reason(self, api):
        r = api.post("/users/v1/register", {"username": "ab", "email": "x", "password": "y"})
        assert r.status_code == 422
        assert sorted(d["field"] for d in r.get_json()["detail"]) == ["email", "password", "username"]
        assert all(d["msg"] for d in r.get_json()["detail"])

    def test_non_json_content_type_is_415(self, api, make_user):
        r = api.post("/books/v1", data="hola", headers={"Content-Type": "text/plain"},
                     token=api.token(make_user()))
        assert r.status_code == 415

    def test_malformed_json_is_400(self, api):
        r = api.post("/users/v1/register", data="{no json", headers={"Content-Type": "application/json"})
        assert r.status_code == 400

    def test_email_regex_dos_payload_is_rejected_fast(self, api, make_user):
        user = make_user()
        r = api.put(f"/users/v1/{user.username}/email", {"email": "a" * 5000 + "@example.com"},
                    token=api.token(user))
        assert r.status_code in (413, 422)


class TestHeadersAndCors:
    EXPECTED = {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
    }

    def test_security_headers_on_success_and_errors(self, api):
        for path, status in (("/health", 200), ("/no-existe", 404), ("/me", 401)):
            r = api.get(path)
            assert r.status_code == status
            for name, value in self.EXPECTED.items():
                assert r.headers.get(name) == value, (path, name)

    def test_evil_origin_gets_no_cors(self, api):
        r = api.get("/health", headers={"Origin": "https://evil.com"})
        assert "Access-Control-Allow-Origin" not in r.headers

    def test_allowed_origin(self, api):
        r = api.get("/health", headers={"Origin": "https://localhost:8443"})
        assert r.headers["Access-Control-Allow-Origin"] == "https://localhost:8443"
        assert "Access-Control-Allow-Credentials" not in r.headers
        assert "Origin" in r.headers.get("Vary", "")

    def test_no_cors_headers_without_origin(self, api):
        assert "Access-Control-Allow-Origin" not in api.get("/health").headers

    def test_preflight(self, api):
        ok = api.request("OPTIONS", "/users/v1/login", headers={
            "Origin": "https://localhost:8443", "Access-Control-Request-Method": "POST"})
        evil = api.request("OPTIONS", "/users/v1/login", headers={
            "Origin": "https://evil.com", "Access-Control-Request-Method": "POST"})
        assert "POST" in ok.headers.get("Access-Control-Allow-Methods", "")
        assert "Access-Control-Allow-Origin" not in evil.headers


class TestErrors:
    def test_unhandled_exception_is_generic_but_logged(self, config, caplog):
        from app import create_app

        app2 = create_app(config)

        @app2.get("/__boom")
        def boom():
            raise RuntimeError("detalle interno /srv/app/x.py password=hunter2")

        try:
            with caplog.at_level(logging.ERROR, logger="kotaro.errors"):
                r = app2.test_client().get("/__boom", environ_base={"REMOTE_ADDR": new_ip()})
        finally:
            app2.extensions["kotaro.engine"].dispose()
        body = r.get_data(as_text=True)
        assert r.status_code == 500
        assert set(r.get_json()) == {"error", "request_id"}
        assert r.get_json()["error"] == "Error interno"
        for leak in ("Traceback", "/srv/", "RuntimeError", "hunter2"):
            assert leak not in body
        record = next(rec for rec in caplog.records if rec.name == "kotaro.errors")
        assert record.exc_info and record.request_id == r.get_json()["request_id"]

    def test_405_is_json_with_allow(self, api):
        r = api.get("/auth/refresh")
        assert r.status_code == 405 and "POST" in r.headers["Allow"]
        assert r.get_json()["error"] == "Método no permitido"

    def test_request_id_from_gateway_is_reused(self, api):
        rid = "0123456789abcdef0123456789abcdef"
        r = api.get("/no-existe", headers={"X-Request-ID": rid})
        assert r.headers["X-Request-ID"] == rid == r.get_json()["request_id"]

    def test_bogus_request_id_is_replaced(self, api):
        r = api.get("/no-existe", headers={"X-Request-ID": "<script>"})
        assert r.headers["X-Request-ID"] != "<script>"


class TestSecurityLogging:
    def test_events_are_logged_without_secrets(self, api, make_user, caplog):
        user = make_user()
        with caplog.at_level(logging.WARNING, logger="kotaro.security"):
            api.login(user, "contraseña-incorrecta-zz")
            tokens = api.tokens(user)
            api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]})
            api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]})  # reuso
        events = [r.event_type for r in caplog.records if r.name == "kotaro.security"]
        assert {"login_failed", "login_success", "token_reuse"} <= set(events)
        dump = " ".join(json.dumps(r.__dict__, default=str) for r in caplog.records)
        for secret in (user.password, "contraseña-incorrecta-zz", tokens["refresh_token"], tokens["auth_token"]):
            assert secret not in dump

    def test_sensitive_detail_keys_are_dropped(self):
        from app.security.events import _clean

        cleaned = _clean({"password": "x", "refresh_token": "y", "reason": "ok", "hash": "z"})
        assert cleaned == {"reason": "ok"}


class TestRateLimitEvidence:
    """Lección del simulacro PB-2: el evento debe decir qué cuenta se atacaba."""

    def test_breach_detail_keeps_the_target_account(self):
        from app.security.ratelimit import breach_detail

        assert breach_detail("LIMITER/login-user:bob/auth.login/5/1/minute") == {
            "scope": "login-user", "target": "bob"}
        assert breach_detail("LIMITER/login-ip:10.0.0.1/auth.login/5/1/minute") == {"scope": "login-ip"}
        assert breach_detail("LIMITER/user:abc/x")["scope"] == "user"

    def test_rate_limited_event_records_the_target(self, client, make_user, db_scalar):
        user = make_user()
        for _ in range(6):
            Api(client).login(user, "mala")
        assert db_scalar("SELECT count(*) FROM kotaro.security_events WHERE event_type = 'rate_limited' "
                         "AND detail->>'target' = :u", u=user.username.lower()) >= 1
