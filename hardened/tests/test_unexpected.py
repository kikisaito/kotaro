"""Escenarios no esperados: entradas maliciosas o raras y carreras de concurrencia.

Propiedad común: la API nunca responde 5xx ni deja la BD en un estado
inconsistente, aunque la entrada sea absurda o las peticiones lleguen a la vez.

Referencias: OWASP API8 (configuración y manejo de errores), API4 (consumo de
recursos), OWASP ASVS V5 (validación de entrada) e ISO 27002 8.28 (codificación
segura) y 8.29 (pruebas de seguridad).
"""

from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text

from .conftest import Api

N_PARALLEL = 12


def _parallel(fn, n=N_PARALLEL):
    """Corre fn(i) n veces a la vez, soltándolas juntas con una barrera."""
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait()
        return fn(i)

    with ThreadPoolExecutor(max_workers=n) as pool:
        return list(pool.map(run, range(n)))


# --------------------------------------------------------------------------
# Entradas inesperadas
# --------------------------------------------------------------------------

class TestNulBytes:
    """PostgreSQL no admite NUL en texto: antes daba 500 en cuatro lugares."""

    def test_nul_in_book_fields(self, api, make_user):
        token = api.token(make_user())
        for body in ({"book_title": "a\u0000b", "secret": "s"}, {"book_title": "t", "secret": "a\u0000b"}):
            assert api.post("/books/v1", body, token=token).status_code == 422

    def test_nul_in_login_username(self, api):
        r = api.post("/users/v1/login", {"username": "a\u0000b", "password": "x"})
        assert r.status_code == 422

    def test_nul_in_register_and_password_change(self, api, make_user):
        r = api.post("/users/v1/register", {"username": "nulx", "email": "n@example.com", "password": "a\u0000" * 8})
        assert r.status_code == 422
        user = make_user()
        r = api.put(f"/users/v1/{user.username}/password",
                    {"current_password": user.password, "password": "Nueva\u0000Contraseña1"}, token=api.token(user))
        assert r.status_code == 422

    def test_nul_in_paths(self, api, make_user):
        token = api.token(make_user("admin"))
        assert api.get("/books/v1/a%00b", token=token).status_code == 404
        assert api.get("/users/v1/a%00b", token=token).status_code == 404

    def test_db_data_error_is_400_not_500(self, app, api, make_user, monkeypatch):
        # Red de seguridad: si un dato inválido llegara a la BD, la respuesta es
        # 400 genérico y no 500. Se fuerza saltándose la validación de Pydantic.
        # Con NUL en el título: el secreto ya no llega como texto (va cifrado).
        import app.routes.books as books
        from app.schemas import BookIn

        monkeypatch.setattr(books, "parse_json", lambda model: BookIn.model_construct(
            book_title="a\u0000b", secret="s"))
        r = api.post("/books/v1", {"book_title": "x", "secret": "s"}, token=api.token(make_user()))
        assert r.status_code == 400
        assert "Traceback" not in r.get_data(as_text=True)


class TestMalformedBodies:
    @pytest.mark.parametrize("raw", [
        "[" * 5000 + "]" * 5000,                               # anidamiento profundo
        '{"username":' + "[" * 3000 + "]" * 3000 + ',"password":"x"}',
        "null", "42", '"hola"', "[]", "true",                  # tipos que no son objeto
        '{"book_title": NaN, "secret": Infinity}',             # literales no estándar
    ])
    def test_never_500(self, api, raw):
        r = api.post("/users/v1/login", data=raw, headers={"Content-Type": "application/json"})
        assert r.status_code in (400, 422), r.status_code

    def test_invalid_utf8_is_400(self, api):
        r = api.post("/users/v1/login", data=b'{"username":"\xff\xfe","password":"x"}',
                     headers={"Content-Type": "application/json"})
        assert r.status_code == 400

    def test_duplicate_keys_last_wins_and_is_harmless(self, api, make_user):
        # JSON con claves repetidas: gana la última (comportamiento estándar).
        # Lo importante: no permite colar un campo que la validación no vea.
        user = make_user()
        raw = json.dumps({"username": "nadie"})[:-1] + f', "username": "{user.username}", ' \
            f'"password": "{user.password}", "admin": true}}'
        assert api.post("/users/v1/login", data=raw, headers={"Content-Type": "application/json"}).status_code == 422

    @pytest.mark.parametrize("query", ["page=" + "9" * 400, "page=-1", "page=1.5", "size=1e3", "page=%00"])
    def test_absurd_pagination(self, api, make_user, query):
        assert api.get(f"/books/v1?{query}", token=api.token(make_user())).status_code == 422

    def test_huge_bearer_token(self, api):
        assert api.get("/me", token="x" * 7000).status_code == 401


class TestUnicode:
    def test_emoji_and_rtl_titles_roundtrip(self, api, make_user):
        token = api.token(make_user())
        title = "📚 libro ‮dlrow‬ ñandú"
        assert api.post("/books/v1", {"book_title": title, "secret": "s"}, token=token).status_code == 200
        from urllib.parse import quote

        r = api.get(f"/books/v1/{quote(title)}", token=token)
        assert r.status_code == 200 and r.get_json()["book_title"] == title

    def test_fullwidth_username_is_rejected(self, api):
        # "ａｌｉｃｅ" (ancho completo) no debe registrarse como otra "alice".
        r = api.post("/users/v1/register",
                     {"username": "ａｌｉｃｅ", "email": "fw@example.com", "password": "x" * 12})
        assert r.status_code == 422

    def test_path_traversal_in_title(self, api, make_user):
        r = api.get("/books/v1/..%2f..%2fetc%2fpasswd", token=api.token(make_user()))
        assert r.status_code == 404


# --------------------------------------------------------------------------
# Carreras de concurrencia
# --------------------------------------------------------------------------

class TestRaces:
    def test_same_refresh_token_in_parallel_never_yields_two_sessions(self, client, make_user, db_scalar):
        user = make_user()
        refresh = Api(client).tokens(user)["refresh_token"]

        codes = _parallel(lambda i: Api(client).post("/auth/refresh", {"refresh_token": refresh}).status_code)
        assert all(c < 500 for c in codes), codes
        assert codes.count(200) <= 1, codes
        # Si alguien ganó la carrera, los demás cuentan como reuso: la familia
        # entera queda revocada (incluido el token nuevo del ganador).
        alive = db_scalar("SELECT count(*) FROM kotaro.refresh_tokens "
                          "WHERE user_id = :u AND revoked_at IS NULL AND used_at IS NULL", u=user.id)
        assert alive == (0 if codes.count(401) else 1)

    def test_parallel_registration_same_username(self, client, db_scalar):
        name = f"r{uuid.uuid4().hex[:10]}"
        codes = _parallel(lambda i: Api(client).post("/users/v1/register", {
            "username": name if i % 2 else name.upper(), "email": f"{name}-{i}@example.com",
            "password": "Contraseña-Larga-1"}).status_code)
        assert sorted(set(codes)) == [200, 409], codes
        assert codes.count(200) == 1
        assert db_scalar("SELECT count(*) FROM kotaro.users WHERE username = :u", u=name) == 1

    def test_parallel_books_same_title(self, client, make_user, db_scalar):
        user = make_user()
        token = Api(client).token(user)
        codes = _parallel(lambda i: Api(client).post(
            "/books/v1", {"book_title": "carrera", "secret": f"s{i}"}, token=token).status_code)
        assert codes.count(200) == 1 and all(c in (200, 409) for c in codes), codes
        assert db_scalar("SELECT count(*) FROM kotaro.books WHERE owner_id = :o", o=user.id) == 1

    def test_failed_login_counter_is_atomic(self, app_engine, make_user, db_scalar):
        # N fallos simultáneos deben contar N (sin "actualizaciones perdidas").
        user = make_user()

        def fail(_):
            with app_engine.begin() as conn:
                conn.execute(text("SELECT kotaro.register_login_failure(:u)"), {"u": user.id})

        _parallel(fail, n=10)
        assert db_scalar("SELECT failed_login_count FROM kotaro.users WHERE id = :i", i=user.id) == 10
        assert db_scalar("SELECT locked_until > now() FROM kotaro.users WHERE id = :i", i=user.id)

    def test_two_last_admins_deleting_each_other(self, client, make_user, owner_engine, db_scalar):
        a, b = make_user("admin"), make_user("admin")
        ta, tb = Api(client).token(a), Api(client).token(b)
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.users SET role = 'user' "
                              "WHERE role = 'admin' AND id NOT IN (:a, :b)"), {"a": a.id, "b": b.id})

        targets = [(ta, b.username), (tb, a.username)]
        codes = _parallel(lambda i: Api(client).delete(f"/users/v1/{targets[i][1]}",
                                                        token=targets[i][0]).status_code, n=2)
        assert all(c < 500 for c in codes), codes
        assert db_scalar("SELECT count(*) FROM kotaro.users WHERE role = 'admin'") >= 1

    def test_parallel_password_changes_keep_one_valid_password(self, client, make_user, db_scalar):
        from app.security.passwords import verify_password

        user = make_user()
        token = Api(client).token(user)
        news = [f"Nueva-Contraseña-{i}-xyz" for i in range(6)]
        codes = _parallel(lambda i: Api(client).put(
            f"/users/v1/{user.username}/password",
            {"current_password": user.password, "password": news[i]}, token=token).status_code, n=6)
        assert all(c in (204, 401, 403) for c in codes), codes
        # Exactamente una de las contraseñas nuevas (la última en confirmarse)
        # queda guardada. Se verifica contra el hash y no con logins: cinco
        # intentos fallidos bloquearían la cuenta y falsearían el resultado.
        stored = db_scalar("SELECT password_hash FROM kotaro.users WHERE id = :i", i=user.id)
        ok = [p for p in news if verify_password(stored, p)]
        assert len(ok) == 1, ok
        assert not verify_password(stored, user.password)


# --------------------------------------------------------------------------
# Fallos de infraestructura (la prueba real de apagar la BD está en
# audits/resilience.sh; aquí se simula el error del driver)
# --------------------------------------------------------------------------

class TestInfrastructureFailures:
    @staticmethod
    def _db_down(monkeypatch):
        from sqlalchemy.exc import OperationalError
        from sqlalchemy.orm import Session

        def boom(self, *args, **kwargs):
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

        monkeypatch.setattr(Session, "execute", boom)
        monkeypatch.setattr(Session, "get", boom)
        monkeypatch.setattr(Session, "scalar", boom)

    def test_readiness_ok(self, api):
        r = api.get("/health/ready")
        assert r.status_code == 200 and r.get_json() == {"status": "ready"}

    def test_db_down_readiness_is_503_and_liveness_stays_200(self, api, monkeypatch):
        self._db_down(monkeypatch)
        r = api.get("/health/ready")
        assert r.status_code == 503 and r.headers["Retry-After"] == "5"
        assert "connection refused" not in r.get_data(as_text=True)
        assert api.get("/health").status_code == 200

    def test_db_down_on_business_endpoint_is_503_without_details(self, api, make_user, monkeypatch):
        token = api.token(make_user())
        self._db_down(monkeypatch)
        r = api.get("/books/v1", token=token)
        assert r.status_code == 503
        assert set(r.get_json()) == {"error", "request_id"}
        assert "connection refused" not in r.get_data(as_text=True)
