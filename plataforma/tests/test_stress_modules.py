"""Estrés y escenarios inesperados, módulo por módulo, de toda la plataforma.

Cada sección ataca un módulo con concurrencia, entradas hostiles y casos
límite. La regla es la misma en todas: nunca un 500, nunca un estado a medias
(dos ganadores de una carrera, un contador tomado, un recurso duplicado), y el
mismo comportamiento seguro que con una petición normal.

Complementa a test_stress.py (fases 7 a 12) y a los escenarios en vivo de
docs/plataforma/estres.md.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import text

from .conftest import Api, new_ip, totp_now


def _parallel(n, fn):
    with ThreadPoolExecutor(max_workers=n) as pool:
        return list(pool.map(fn, range(n)))


def _no_5xx(statuses):
    assert all(s < 500 for s in statuses), statuses


# --- 1. Cuentas ------------------------------------------------------------------------------------

class TestAccounts:
    def test_deeply_nested_json_body_is_a_400_not_a_500(self, api, make_account):
        """16 KB de "[" anidados (más que el límite de recursión de Python), sin sesión."""
        body = b"[" * 8000 + b"]" * 8000
        for path in ("/auth/register", "/auth/login", "/auth/refresh"):
            r = api.request("POST", path, data=body, content_type="application/json")
            assert r.status_code in (400, 413, 422), (path, r.status_code)
        token = api.token(make_account())
        r = api.request("POST", "/projects", data=body, content_type="application/json", token=token)
        assert r.status_code in (400, 413, 422)

    @pytest.mark.parametrize("body", [b"[]", b"null", b'"texto"', b"123", b'{"username": {"$gt": ""}}',
                                      b'{"username": ["a"], "password": true}', "{\"username\": \"\u0000\"}".encode(),
                                      b"\xff\xfe{}", b'{"a":1,"a":2}'])
    def test_odd_json_bodies(self, api, body):
        r = api.request("POST", "/auth/login", data=body, content_type="application/json")
        assert r.status_code in (400, 401, 422), (body, r.status_code)

    def test_oversized_body_is_413(self, api):
        r = api.request("POST", "/auth/register", data=b'{"x": "' + b"a" * 20_000 + b'"}',
                        content_type="application/json")
        assert r.status_code == 413

    @pytest.mark.parametrize("username", ["a" * 1000, "admin‮", "ñandú", "a b", "<script>", "../../etc",
                                          "a\x00b", "ＡＤＭＩＮ", ""])
    def test_hostile_usernames(self, api, username):
        r = api.post("/auth/register", {"username": username, "email": f"{uuid.uuid4().hex[:8]}@example.com",
                                        "password": "Una-Clave-Larga-12345"})
        assert r.status_code in (201, 409, 422), r.status_code
        if r.status_code == 201:
            assert r.get_json()["username"] == username

    def test_concurrent_registration_of_the_same_username(self, app):
        name = "race" + uuid.uuid4().hex[:8]

        def register(i):
            return Api(app.test_client()).post("/auth/register", {
                "username": name, "email": f"{name}{i}@example.com", "password": "Una-Clave-Larga-12345"}).status_code
        statuses = _parallel(12, register)
        _no_5xx(statuses)
        assert statuses.count(201) == 1 and set(statuses) - {201} <= {409, 422, 429}

    def test_concurrent_refresh_of_the_same_token(self, app, api, make_account):
        """Diez pestañas refrescan a la vez con el mismo refresh token: uno solo gana; el reuso se contiene."""
        user = make_account()
        refresh = api.tokens(user)["refresh_token"]
        ip = new_ip()

        def do(_):
            return Api(app.test_client(), ip=ip).post("/auth/refresh", {"refresh_token": refresh}).status_code
        statuses = _parallel(10, do)
        _no_5xx(statuses)
        assert statuses.count(200) <= 1 and set(statuses) <= {200, 401, 429}

    def test_concurrent_brute_force_locks_and_never_lets_in(self, app, make_account):
        user = make_account()

        def attempt(i):
            return Api(app.test_client()).post("/auth/login", {"username": user.username,
                                                               "password": f"incorrecta-{i}-xxxxxx"}).status_code
        statuses = _parallel(20, attempt)
        _no_5xx(statuses)
        assert 200 not in statuses and {401, 429} >= set(statuses)
        # la contraseña correcta, ya bloqueada la cuenta, tampoco entra todavía
        r = Api(app.test_client()).post("/auth/login", {"username": user.username, "password": user.password})
        assert r.status_code in (401, 429)

    def test_totp_code_cannot_be_replayed(self, api, make_account):
        user = make_account(mfa=True)
        code = totp_now(user)
        first = api.post("/auth/login", {"username": user.username, "password": user.password, "totp": code})
        second = api.post("/auth/login", {"username": user.username, "password": user.password, "totp": code})
        assert first.status_code == 200 and second.status_code == 401

    def test_account_deleted_while_requests_are_in_flight(self, app, api, make_account):
        user = make_account()
        token = api.token(user)

        def hammer(_):
            return Api(app.test_client()).get("/projects", token=token).status_code
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(hammer, i) for i in range(30)]
            r = api.delete("/me", {"current_password": user.password, "confirm_username": user.username}, token=token)
            statuses = [f.result() for f in futures]
        assert r.status_code == 204
        _no_5xx(statuses)
        assert api.get("/projects", token=token).status_code == 401


# --- 2. Proyectos y verificación ---------------------------------------------------------------

class TestProjects:
    @pytest.mark.parametrize("url", [
        "http://2130706433/", "http://0x7f.0.0.1/", "http://017700000001/", "http://127.1/", "http://[::1]/",
        "http://[::ffff:127.0.0.1]/", "http://localhost./", "http://LOCALHOST/", "http://user:pw@api.example.com/",
        "http://api.example.com:0/", "http://api.example.com:65536/", "gopher://api.example.com/", "file:///etc/passwd",
        "http://169.254.169.254/latest/", "http://metadata.google.internal/", "http://a" + ".b" * 200 + "/",
        "http://xn--80ak6aa92e.com/", "https://api.example.com/\r\nX-Inyectada: 1", "javascript:alert(1)",
        "http://[fd00::1]/", "http://100.64.0.1/", "http://0.0.0.0/", "https://" + "a" * 3000 + ".com/",
    ])
    def test_hostile_base_urls_never_500_and_never_private(self, api, make_account, url):
        token = api.token(make_account())
        r = api.post("/projects", {"name": "x", "base_url": url}, token=token)
        assert r.status_code in (201, 422), (url, r.status_code)
        if r.status_code == 201:      # solo nombres públicos de verdad (p. ej. un IDN válido)
            assert r.get_json()["is_lab"] is False

    def test_concurrent_project_creation(self, app, api, make_account):
        token = api.token(make_account())

        def create(i):
            return Api(app.test_client()).post("/projects", {"name": f"p{i}", "base_url": f"https://p{i}.example.com"},
                                               token=token).status_code
        statuses = _parallel(15, create)
        _no_5xx(statuses)
        listed = api.get("/projects", token=token).get_json()["items"]
        assert len(listed) == statuses.count(201)

    def test_verification_file_server_misbehaving(self, monkeypatch):
        """El archivo de verificación lo sirve el dueño: puede ser enorme, lento, una redirección o HTML."""
        from app import verification as verif
        from app.security.safe_http import SafeClient, Target

        class Bad(BaseHTTPRequestHandler):
            mode = "huge"

            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                if Bad.mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/")
                    self.end_headers()
                    return
                if Bad.mode == "slow":
                    time.sleep(3)
                body = {"huge": b"x" * 5_000_000, "html": b"<html>codigo</html>", "slow": b"codigo",
                        "bom": "﻿codigo\n".encode()}.get(Bad.mode, b"")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Bad)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        authority = f"127.0.0.1:{server.server_address[1]}"
        try:
            client = SafeClient(Target(authority, lab=True))
            for mode, expected in (("huge", "content_mismatch"), ("html", "content_mismatch"),
                                   ("redirect", "blocked_destination"), ("bom", None)):
                Bad.mode = mode
                result = verif.check_file(f"http://{authority}", authority, "codigo", client)
                assert result.ok is (expected is None) and (expected is None or result.reason == expected), (mode, result)
            Bad.mode = "slow"
            monkeypatch.setattr("app.security.safe_http.READ_TIMEOUT", 1.0)
            result = verif.check_file(f"http://{authority}", authority, "codigo", SafeClient(Target(authority, lab=True)))
            assert not result.ok and result.reason == "timeout"
        finally:
            server.shutdown()
            server.server_close()

    @pytest.mark.parametrize("records", [[], ["x" * 10_000] * 50, ["kotaro-verification=otro"],
                                         ["\x00kotaro-verification=", "kotaro-verification=" + "a" * 5000]])
    def test_dns_verification_with_odd_records(self, records):
        from app import verification as verif
        result = verif.check_dns("api.example.com", "codigo-correcto", lambda host: records)
        assert result.ok is False and result.reason in ("dns_missing", "content_mismatch")
        assert len(result.found or "") <= 200


# --- 3. Contratos --------------------------------------------------------------------------------

def _project(api, make_account, url="https://contrato.example.com"):
    token = api.token(make_account())
    return token, api.post("/projects", {"name": "c", "base_url": url}, token=token).get_json()["id"]


def _upload(api, token, pid, body, ctype="application/yaml"):
    return api.request("POST", f"/projects/{pid}/contracts", data=body, content_type=ctype, token=token)


class TestContracts:
    @pytest.mark.parametrize("doc, code", [
        ("openapi: 3.0.0\na: &x [1]\nb: *x\n", "invalid_contract"),                           # alias
        ("openapi: 3.0.0\nx: !!python/object/apply:os.system ['id']\n", "invalid_contract"),  # etiqueta peligrosa
        ('{"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, '
         '"paths": {"/a": {"get": {"responses": {"200": {"$ref": "https://evil.example/x"}}}}}}',
         "external_ref"),                                                     # $ref externo: se acepta y NUNCA se sigue
        ('{"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"$ref": "#/a/b"}}}}}, '
         '"a": {"b": {"$ref": "#/a/b"}}}', None),                                                # $ref circular
        ("{}", "invalid_contract"), ("openapi: 9.9.9\npaths: {}\n", "invalid_contract"),
        ("\xff\xfe", "invalid_contract"), ("- just\n- a list\n", "invalid_contract"),
    ])
    def test_hostile_contracts(self, api, make_account, doc, code):
        token, pid = _project(api, make_account)
        r = _upload(api, token, pid, doc.encode("latin-1") if doc.startswith("\xff") else doc.encode())
        assert r.status_code in (201, 422), (doc[:40], r.status_code)
        if code == "external_ref":
            assert r.status_code == 201 and "external_ref" in {w["code"] for w in r.get_json()["warnings"]}
        elif code:
            assert r.status_code == 422 and r.get_json()["code"] == code

    def test_contract_over_5_mb_is_rejected(self, api, make_account):
        token, pid = _project(api, make_account)
        r = _upload(api, token, pid, b"openapi: 3.0.0\nx: '" + b"a" * (5 * 1024 * 1024 + 10) + b"'\n")
        assert r.status_code in (413, 422)

    def test_contract_at_and_over_the_operation_limit(self, api, make_account):
        def doc(n):
            paths = {f"/r{i}/{{id}}": {m: {"responses": {"200": {"description": "ok"}}} for m in ("get", "put")}
                     for i in range(n // 2)}
            return json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}).encode()
        token, pid = _project(api, make_account)
        started = time.monotonic()
        r = _upload(api, token, pid, doc(2000), "application/json")
        assert r.status_code == 201 and r.get_json()["operations"] == 2000, r.get_json()
        assert time.monotonic() - started < 60
        assert api.get(f"/projects/{pid}/operations", token=token).get_json()["summary"]["total"] == 2000
        r = _upload(api, token, pid, doc(2002), "application/json")
        assert r.status_code == 422 and r.get_json()["reason"] == "too_many_operations"

    def test_concurrent_contract_uploads(self, app, api, make_account):
        token, pid = _project(api, make_account)
        doc = json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
                          "paths": {"/a": {"get": {"responses": {"200": {"description": "ok"}}}}}}).encode()

        def upload(i):
            return Api(app.test_client()).request("POST", f"/projects/{pid}/contracts", data=doc,
                                                  content_type="application/json", token=token).status_code
        statuses = _parallel(8, upload)
        _no_5xx(statuses)
        numbers = [v["number"] for v in api.get(f"/projects/{pid}/contracts", token=token).get_json()["items"]]
        assert len(numbers) == len(set(numbers)) == statuses.count(201)     # sin números de versión repetidos
        ops = api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]
        assert len(ops) == 1                                                 # una sola operación estable


# --- 4. Identidades y recursos -------------------------------------------------------------------

class TestIdentities:
    def test_concurrent_resource_creation_with_the_same_value(self, app, api, make_account):
        token, pid = _project(api, make_account)
        owner = api.post(f"/projects/{pid}/identities", {"name": "Dueña", "auth_type": "bearer",
                                                         "credential": {"token": "t" * 30}}, token=token).get_json()["id"]

        def create(i):
            return Api(app.test_client()).post(f"/projects/{pid}/resources", {
                "identity_id": owner, "resource_type": "books", "value": "mismo"}, token=token).status_code
        statuses = _parallel(10, create)
        _no_5xx(statuses)
        assert statuses.count(201) == 1
        assert len(api.get(f"/projects/{pid}/resources", token=token).get_json()["items"]) == 1

    def test_concurrent_identities_with_the_same_name(self, app, api, make_account):
        token, pid = _project(api, make_account)

        def create(i):
            return Api(app.test_client()).post(f"/projects/{pid}/identities", {
                "name": "Igual", "auth_type": "bearer", "credential": {"token": f"tok-{i}-" + "x" * 20}},
                token=token).status_code
        statuses = _parallel(10, create)
        _no_5xx(statuses)
        assert statuses.count(201) == 1

    @pytest.mark.parametrize("credential", [{"token": "x" * 5000}, {"token": "‮\u0000"}, {"token": ["a"]},
                                            {"token": {"$ne": 1}}, {}, {"token": "a", "extra": "b"}])
    def test_hostile_credentials(self, api, make_account, credential):
        token, pid = _project(api, make_account)
        r = api.post(f"/projects/{pid}/identities", {"name": f"i{uuid.uuid4().hex[:6]}", "auth_type": "bearer",
                                                     "credential": credential}, token=token)
        assert r.status_code in (201, 422), r.status_code
        if r.status_code == 201:
            assert "token" not in json.dumps(r.get_json()) or r.get_json()["credential_suffix"]


# --- 5. Ejecuciones, cola y worker ---------------------------------------------------------------

class TestRunsQueue:
    def test_concurrent_run_creation_one_winner(self, lab_project):
        app, api, token, pid = lab_project

        def create(i):
            return Api(app.test_client()).post(f"/projects/{pid}/runs", {"modules": ["configuration"]},
                                               token=token).status_code
        statuses = _parallel(15, create)
        _no_5xx(statuses)
        assert statuses.count(201) == 1 and set(statuses) - {201} <= {409, 429}

    def test_cancel_races_with_itself(self, lab_project):
        app, api, token, pid = lab_project
        api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)

        def cancel(i):
            return Api(app.test_client()).post(f"/projects/{pid}/runs/1/cancel", token=token).status_code
        statuses = _parallel(10, cancel)
        _no_5xx(statuses)
        assert statuses.count(200) >= 1 and set(statuses) <= {200, 409}
        assert api.get(f"/projects/{pid}/runs/1", token=token).get_json()["status"] == "cancelled"

    def test_many_workers_claim_each_run_once(self, lab_project, owner_engine, settings):
        import psycopg
        from app.worker import Worker
        app, api, token, pid = lab_project
        api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)
        conns = [psycopg.connect(host=settings.db_host, port=settings.db_port, dbname=settings.db_name,
                                 user=settings.db_user, password=settings.db_password) for _ in range(8)]
        try:
            claims = _parallel(8, lambda i: Worker(lambda c=conns[i]: c, name=f"w{i}").claim())
        finally:
            for c in conns:
                c.close()
        assert sum(c is not None for c in claims) == 1


@pytest.fixture
def lab_project(lab_app, fake, make_account):
    from app.security.ratelimit import limiter
    from .test_runs import SPEC
    with lab_app.app_context():
        limiter.reset()
    api = Api(lab_app.test_client())
    token = api.token(make_account())
    pid = api.post("/projects", {"name": "q", "base_url": f"http://{fake}"}, token=token).get_json()["id"]
    api.request("POST", f"/projects/{pid}/contracts", data=SPEC, content_type="application/json", token=token)
    api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token)
    ops = {(o["method"], o["path"]): o["id"] for o in api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]}
    api.patch(f"/projects/{pid}/operations", {"operation_ids": list(ops.values()), "policy": "authenticated"}, token=token)
    api.post(f"/projects/{pid}/identities", {"name": "Ana", "auth_type": "login", "login_operation_id": ops[("POST", "/login")],
                                             "credential": {"username": "ana", "password": "una-clave-larga-123"}},
             token=token)
    return lab_app, api, token, pid


from .test_runs import _empty_queue, _reset_fake, fake, lab_app, settings  # noqa: E402,F401


# --- 6. safe_http contra servidores rotos --------------------------------------------------------

class Broken(BaseHTTPRequestHandler):
    mode = "ok"

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        m = Broken.mode
        if m == "loop":
            self.send_response(302)
            self.send_header("Location", self.path + "x")
            self.end_headers()
        elif m == "endless":
            self.send_response(200)
            self.end_headers()
            try:
                for _ in range(100_000):
                    self.wfile.write(b"x" * 1024)
            except OSError:
                pass
        elif m == "drip":
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.5)
            except OSError:
                pass
        elif m == "cut":
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"incompleto")
            self.connection.close()
        elif m == "garbage":
            self.wfile.write(b"ESTO NO ES HTTP\r\n\r\n")
        elif m == "header_bomb":
            self.send_response(200)
            for i in range(500):
                self.send_header(f"X-H{i}", "v" * 100)
            self.end_headers()


@pytest.fixture(scope="module")
def broken_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Broken)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


class TestSafeHttp:
    @pytest.mark.parametrize("mode, outcome", [("loop", "too_many_redirects"), ("endless", "truncated"),
                                               ("drip", "timeout"), ("cut", "error_or_short"),
                                               ("garbage", "connection_error"), ("header_bomb", "error_or_ok")])
    def test_broken_servers(self, broken_server, monkeypatch, mode, outcome):
        from app.security import safe_http
        from app.security.safe_http import BlockedDestination, FetchError, SafeClient, Target
        monkeypatch.setattr(safe_http, "READ_TIMEOUT", 1.0)
        monkeypatch.setattr(safe_http, "TOTAL_TIMEOUT", 3.0)
        Broken.mode = mode
        client = SafeClient(Target(broken_server, lab=True))
        started = time.monotonic()
        try:
            r = client.get(f"http://{broken_server}/a", max_bytes=64 * 1024)
            result = ("truncated" if r.truncated else "ok", r)
        except BlockedDestination as exc:
            result = (exc.reason, None)
        except FetchError as exc:
            result = (exc.reason, None)
        assert time.monotonic() - started < 20
        if outcome == "too_many_redirects":
            assert result[0] == "too_many_redirects"
        elif outcome == "truncated":
            assert result[0] == "truncated" and len(result[1].body) == 64 * 1024
        elif outcome == "timeout":
            assert result[0] in ("timeout", "connection_error")
        elif outcome == "connection_error":
            assert result[0] == "connection_error"
        else:
            assert result[0] in ("ok", "truncated", "connection_error", "timeout")


# --- 7. Runner de Nuclei (plataforma/nuclei/runner.py) -------------------------------------------

def _runner():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "nuclei" / "runner.py"
    if not path.exists():
        pytest.skip("el runner de Nuclei no está en la imagen de pruebas")
    spec = importlib.util.spec_from_file_location("nuclei_runner", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("body", [
    {"target": "-u http://evil", "proxy_token": "a" * 30}, {"target": "http://x -t /etc", "proxy_token": "a" * 30},
    {"target": "file:///etc/passwd", "proxy_token": "a" * 30}, {"target": "http://x", "proxy_token": "a;rm -rf /"},
    {"target": "http://x", "proxy_token": "a" * 30, "rate_limit": 10_000},
    {"target": "http://x", "proxy_token": "a" * 30, "timeout_seconds": -1},
    {"target": "http://x", "proxy_token": "a" * 30, "severity": ["critical", "; ls"]},
    {"target": "http://user:pw@x", "proxy_token": "a" * 30}, {"target": ["http://x"], "proxy_token": "a" * 30},
])
def test_nuclei_runner_rejects_hostile_scan_requests(body):
    runner = _runner()
    with pytest.raises(ValueError):
        runner.validate(body)


def test_nuclei_runner_command_is_a_fixed_argument_list():
    runner = _runner()
    cmd = runner.command("http://api.example.com/x?a=1&b=$(id)", "tok_" + "a" * 26, 5, ["high"])
    assert cmd[0] == "nuclei" and "-u" in cmd and cmd[cmd.index("-u") + 1] == "http://api.example.com/x?a=1&b=$(id)"
    assert "-ni" in cmd and "-duc" in cmd and any("dos" in a for a in cmd)          # sin interactsh, sin intrusivas


# --- 8. Hallazgos: carreras en aceptar y revertir -------------------------------------------------

def test_concurrent_accept_has_one_winner(lab_project, worker_conn, settings, monkeypatch):
    from app.engine.modules import MODULES
    from .test_findings import Toggle
    from .test_runs import _execute
    app, api, token, pid = lab_project
    monkeypatch.setitem(MODULES, "authentication", Toggle())
    Toggle.mode, Toggle.rules = "detect", ("",)
    api.post(f"/projects/{pid}/runs", {"modules": ["authentication"]}, token=token)
    _execute(worker_conn, settings, MODULES)
    fid = api.get(f"/projects/{pid}/findings", token=token).get_json()["items"]
    if not fid:
        pytest.skip("sin identidades con login en este proyecto")
    fid = fid[0]["id"]

    def accept(i):
        return Api(app.test_client()).post(f"/projects/{pid}/findings/{fid}/accept", {
            "reason": "accepted_risk", "justification": f"Aceptado en paralelo {i}"}, token=token).status_code
    statuses = _parallel(10, accept)
    _no_5xx(statuses)
    assert statuses.count(200) == 1 and set(statuses) <= {200, 409}


@pytest.fixture
def worker_conn(settings):
    import psycopg
    conn = psycopg.connect(host=settings.db_host, port=settings.db_port, dbname=settings.db_name,
                           user=settings.db_user, password=settings.db_password)
    yield conn
    conn.close()


# --- 9. Reportes, paquete y administración ---------------------------------------------------

def test_concurrent_package_generation_is_consistent(lab_project, worker_conn, settings):
    from app.engine.modules import MODULES
    from .test_runs import _execute
    app, api, token, pid = lab_project
    api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)
    _execute(worker_conn, settings, MODULES)

    def generate(i):
        r = Api(app.test_client()).post(f"/projects/{pid}/runs/1/protection-package", token=token)
        return r.status_code, r.headers.get("X-Package-SHA256")
    out = _parallel(8, generate)
    _no_5xx([s for s, _ in out])
    assert {s for s, _ in out} <= {201, 429} and len({h for s, h in out if s == 201}) == 1
    for fmt in ("json", "html", "xlsx"):
        assert api.get(f"/projects/{pid}/runs/1/report?format={fmt}", token=token).status_code == 200


def test_audit_log_with_many_events(api, make_account, owner_engine):
    admin = make_account(role="admin")
    token = api.token(admin)
    with owner_engine.begin() as c:
        c.execute(text("INSERT INTO platform.security_events (event_type, detail) "
                       "SELECT 'login_failed', jsonb_build_object('n', g) FROM generate_series(1, 20000) g"))
    started = time.monotonic()
    page, pages = api.get("/admin/audit-log?limit=200&event_type=login_failed", token=token).get_json(), 1
    while page["next_before_id"] and pages < 10:
        page = api.get(f"/admin/audit-log?limit=200&event_type=login_failed&before_id={page['next_before_id']}",
                       token=token).get_json()
        pages += 1
    assert pages == 10 and time.monotonic() - started < 10
    for q in ("before_id=-1", "before_id=99999999999999", "since=2999-01-01T00:00:00", "limit=1"):
        assert api.get(f"/admin/audit-log?{q}", token=token).status_code == 200, q
    assert api.get("/admin/stats?days=365", token=token).status_code == 200


# --- 10. ZAP y Nuclei con respuestas rotas o enormes de sus servicios ------------------------------

def _weird_alerts(n):
    odd = [{"pluginId": None, "alert": None, "risk": None, "url": None},
           {"pluginId": "1", "risk": "Extremo", "url": 12345, "method": None},
           {"pluginId": "2", "risk": "High", "url": "no es una url", "attack": "\x00" * 10_000},
           {"pluginId": ["x"], "risk": "Low", "url": "http://api.lab:5000/" + "a" * 10_000, "evidence": {"x": 1}}]
    many = [{"pluginId": str(i % 50), "alert": f"A{i}", "risk": "Medium", "confidence": "Medium", "method": "GET",
             "url": f"http://api.lab:5000/books/b{i}"} for i in range(n)]
    return odd + many


def test_zap_normalization_survives_weird_and_huge_alert_lists():
    from app.engine.modules import MODULES
    from .test_modules import FakeApi, make_ctx
    ctx = make_ctx(FakeApi(secure=False))
    started = time.monotonic()
    detections = MODULES["zap"]._normalize(ctx, _weird_alerts(10_000))
    assert time.monotonic() - started < 10
    assert len(detections) <= 60                         # deduplicado por regla y operación
    assert all(len(d["title"]) <= 200 for d in detections)


def test_nuclei_normalization_survives_weird_findings():
    from app.engine.modules import MODULES
    from .test_modules import FakeApi, make_ctx
    ctx = make_ctx(FakeApi(secure=False))
    weird = [{"template_id": None}, {"template_id": 1, "severity": ["high"], "matched_at": 123},
             {"template_id": "x", "matched_at": "http://api.lab:5000/books/b1", "extracted": [None, 1, {"a": 1}]},
             {"template_id": "y", "name": "n" * 10_000, "severity": "CRITICAL", "matched_at": "javascript:alert(1)"}]
    detections = MODULES["nuclei"]._normalize(ctx, weird * 2000)
    assert len(detections) <= 8 and all(len(d["title"]) <= 200 for d in detections)
    assert {d["severity"] for d in detections} <= {"critical", "high", "medium", "low", "info"}
