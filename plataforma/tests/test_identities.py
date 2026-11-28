"""Fase 5: identidades de prueba y recursos, contra una API falsa real (excepción de laboratorio)."""

from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import text

from app import create_app
from app.config import Config
from app.engine.auth import suffix_of

from .conftest import Api

TOKENS = {"tok-alice-0123456789": "alice", "tok-bob-0123456789xx": "bob"}
ORDERS = {"alice": [{"id": 1}, {"id": 2}, {"id": 99}], "bob": [{"id": 3}, {"id": 99}]}


class FakeApi(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _who(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        token = token or self.headers.get("X-Api-Key")
        cookie = self.headers.get("Cookie", "")
        if cookie.startswith("sid="):
            token = token or cookie[4:]
        return TOKENS.get(token)

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/login" and body.get("username") == "alice" and body.get("password") == "clave-de-alice-123":
            return self._send(200, {"data": {"auth_token": "tok-alice-0123456789"}})
        return self._send(401, {"error": "no"})

    def do_GET(self):  # noqa: N802
        who = self._who()
        if who is None:
            return self._send(401, {"error": "no autenticado"})
        if self.path == "/me":
            return self._send(200, {"user": who})
        if self.path == "/orders":
            return self._send(200, {"items": ORDERS[who]})
        return self._send(404, {"error": "no"})


SPEC = json.dumps({
    "openapi": "3.0.3", "info": {"title": "fake", "version": "1"},
    "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
    "security": [{"b": []}],
    "paths": {
        "/login": {"post": {"security": [], "responses": {"200": {"description": "ok"}}}},
        "/me": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/orders": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/orders/{orderId}": {"get": {"parameters": [{"name": "orderId", "in": "path", "required": True,
                                                      "schema": {"type": "integer"}}],
                                      "responses": {"200": {"description": "ok"}}}},
    },
}).encode()


@pytest.fixture(scope="module")
def fake_api():
    httpd = HTTPServer(("127.0.0.1", 0), FakeApi)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(scope="module")
def lab_app(config, fake_api):
    app = create_app(Config(**{**config.__dict__, "lab_mode": True, "lab_targets": (fake_api,)}))
    yield app
    app.extensions["kotaro.engine"].dispose()


@pytest.fixture
def ctx(lab_app, fake_api, make_account):
    """Un usuario con un proyecto de laboratorio sobre la API falsa, con el contrato importado."""
    from app.security.ratelimit import limiter
    with lab_app.app_context():
        limiter.reset()
    api = Api(lab_app.test_client())
    token = api.token(make_account())
    pid = api.post("/projects", {"name": "Fake", "base_url": f"http://{fake_api}"}, token=token).get_json()["id"]
    api.request("POST", f"/projects/{pid}/contracts", data=SPEC, content_type="application/json", token=token)
    ops = {(o["method"], o["path"]): o["id"] for o in api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]}
    return api, token, pid, ops


def _verify(api, token, pid):
    assert api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token).status_code == 200


def _add(api, token, pid, **body):
    body.setdefault("name", f"id-{uuid.uuid4().hex[:6]}")
    return api.post(f"/projects/{pid}/identities", body, token=token)


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    if code:
        assert r.get_json()["code"] == code, r.get_json()
    return r.get_json()


# --- Alta y enmascarado -------------------------------------------------------------------

class TestIdentities:
    def test_anonymous_exists_and_is_protected(self, ctx):
        api, token, pid, ops = ctx
        items = api.get(f"/projects/{pid}/identities", token=token).get_json()["items"]
        assert [i["auth_type"] for i in items] == ["none"] and items[0]["anonymous"]
        anon = items[0]["id"]
        _problem(api.delete(f"/projects/{pid}/identities/{anon}", token=token), 409, "anonymous_identity")
        _problem(api.patch(f"/projects/{pid}/identities/{anon}", {"name": "x"}, token=token), 409, "anonymous_identity")

    @pytest.mark.parametrize("auth_type, credential, field_name", [
        ("bearer", {"token": "tok-alice-0123456789"}, None),
        ("cookie", {"value": "tok-bob-0123456789xx"}, "sid"),
        ("header", {"value": "tok-bob-0123456789xx"}, "X-Api-Key"),
    ])
    def test_credentials_are_encrypted_and_masked(self, ctx, owner_engine, auth_type, credential, field_name):
        api, token, pid, ops = ctx
        r = _add(api, token, pid, auth_type=auth_type, credential=credential, field_name=field_name)
        assert r.status_code == 201
        body = r.get_json()
        secret = next(iter(credential.values()))
        assert body["credential_suffix"] == secret[-4:] and secret not in json.dumps(body)
        with owner_engine.connect() as c:
            blob = c.execute(text("SELECT encrypted_credential FROM platform.identities WHERE id = :i"),
                             {"i": body["id"]}).scalar_one()
        assert secret.encode() not in bytes(blob)   # en la BD, solo cifrada

    def test_short_secrets_reveal_less(self):
        assert (suffix_of("x" * 20), suffix_of("abcdefghij"), suffix_of("abc")) == ("xxxx", "ij", "")

    @pytest.mark.parametrize("body", [
        {"auth_type": "bearer", "credential": {}},
        {"auth_type": "bearer", "credential": {"token": "t", "password": "p"}},
        {"auth_type": "header", "credential": {"value": "v"}},
        {"auth_type": "header", "credential": {"value": "v"}, "field_name": "Host"},
        {"auth_type": "header", "credential": {"value": "v\r\nX-Inyectada: 1"}, "field_name": "X-Key"},
        {"auth_type": "bearer", "credential": {"token": "t"}, "field_name": "X-Key"},
        {"auth_type": "login", "credential": {"username": "a", "password": "b"}},
        {"auth_type": "none", "credential": {}},
    ])
    def test_invalid_credentials(self, ctx, body):
        api, token, pid, ops = ctx
        _problem(_add(api, token, pid, **body), 422)

    def test_login_operation_must_be_a_post(self, ctx):
        api, token, pid, ops = ctx
        r = _add(api, token, pid, auth_type="login", credential={"username": "a", "password": "b"},
                 login_operation_id=ops[("GET", "/me")])
        _problem(r, 422, "invalid_login_operation")

    def test_names_are_unique_and_freed_on_delete(self, ctx, owner_engine):
        api, token, pid, ops = ctx
        first = _add(api, token, pid, name="Ana", auth_type="bearer", credential={"token": "tok-alice-0123456789"})
        _problem(_add(api, token, pid, name="Ana", auth_type="bearer", credential={"token": "x" * 10}), 409,
                 "identity_name_taken")
        iid = first.get_json()["id"]
        api.post(f"/projects/{pid}/resources", {"identity_id": iid, "resource_type": "orders", "value": "1"}, token=token)
        assert api.delete(f"/projects/{pid}/identities/{iid}", token=token).status_code == 204
        with owner_engine.connect() as c:
            row = c.execute(text("SELECT encrypted_credential, credential_suffix, deleted_at FROM platform.identities "
                                 "WHERE id = :i"), {"i": iid}).one()
            resources = c.execute(text("SELECT count(*) FROM platform.resources WHERE identity_id = :i"),
                                  {"i": iid}).scalar_one()
        assert row[0] is None and row[1] is None and row[2] is not None and resources == 0
        assert _add(api, token, pid, name="Ana", auth_type="bearer", credential={"token": "y" * 10}).status_code == 201

    def test_new_credential_replaces_the_old_one(self, ctx):
        api, token, pid, ops = ctx
        iid = _add(api, token, pid, auth_type="bearer", credential={"token": "a" * 20}).get_json()["id"]
        r = api.patch(f"/projects/{pid}/identities/{iid}", {"credential": {"token": "b" * 16 + "nuev"}}, token=token)
        assert r.get_json()["credential_suffix"] == "nuev"
        _problem(api.patch(f"/projects/{pid}/identities/{iid}", {"credential": {"value": "x"}}, token=token), 422)

    def test_foreign_project(self, ctx, make_account):
        api, token, pid, ops = ctx
        other = api.token(make_account())
        _problem(api.get(f"/projects/{pid}/identities", token=other), 404)


# --- Probar la credencial ---------------------------------------------------------------------

class TestCredentialCheck:
    def test_requires_a_verified_project(self, ctx):
        api, token, pid, ops = ctx
        iid = _add(api, token, pid, auth_type="bearer", credential={"token": "tok-alice-0123456789"}).get_json()["id"]
        _problem(api.post(f"/projects/{pid}/identities/{iid}/test", token=token), 409, "project_not_verified")

    @pytest.mark.parametrize("body", [
        {"auth_type": "bearer", "credential": {"token": "tok-alice-0123456789"}},
        {"auth_type": "cookie", "credential": {"value": "tok-bob-0123456789xx"}, "field_name": "sid"},
        {"auth_type": "header", "credential": {"value": "tok-bob-0123456789xx"}, "field_name": "X-Api-Key"},
    ])
    def test_valid_credentials(self, ctx, body):
        api, token, pid, ops = ctx
        _verify(api, token, pid)
        iid = _add(api, token, pid, **body).get_json()["id"]
        r = api.post(f"/projects/{pid}/identities/{iid}/test", token=token).get_json()
        assert r == {"ok": True, "status_code": 200, "reason": None, "operation": "GET /me"}

    def test_automatic_login(self, ctx):
        api, token, pid, ops = ctx
        _verify(api, token, pid)
        iid = _add(api, token, pid, auth_type="login", login_operation_id=ops[("POST", "/login")],
                   credential={"username": "alice", "password": "clave-de-alice-123", "token_field": "data.auth_token"}
                   ).get_json()["id"]
        assert api.post(f"/projects/{pid}/identities/{iid}/test", token=token).get_json()["ok"] is True
        bad = _add(api, token, pid, auth_type="login", login_operation_id=ops[("POST", "/login")],
                   credential={"username": "alice", "password": "incorrecta"}).get_json()["id"]
        r = api.post(f"/projects/{pid}/identities/{bad}/test", token=token).get_json()
        assert (r["ok"], r["reason"], r["status_code"]) == (False, "login_rejected", 401)

    def test_rejected_token_marks_the_identity_expired(self, ctx):
        api, token, pid, ops = ctx
        _verify(api, token, pid)
        iid = _add(api, token, pid, auth_type="bearer", credential={"token": "vencido-0123456789"}).get_json()["id"]
        r = api.post(f"/projects/{pid}/identities/{iid}/test", token=token).get_json()
        assert (r["ok"], r["status_code"]) == (False, 401)
        identity = next(i for i in api.get(f"/projects/{pid}/identities", token=token).get_json()["items"] if i["id"] == iid)
        assert identity["status"] == "expired_credential" and identity["last_test_status_code"] == 401


# --- Recursos ---------------------------------------------------------------------------------------

class TestResources:
    def test_manual_resources(self, ctx):
        api, token, pid, ops = ctx
        a = _add(api, token, pid, auth_type="bearer", credential={"token": "tok-alice-0123456789"}).get_json()["id"]
        b = _add(api, token, pid, auth_type="bearer", credential={"token": "tok-bob-0123456789xx"}).get_json()["id"]
        r = api.post(f"/projects/{pid}/resources", {"identity_id": a, "resource_type": "orders", "value": "1"}, token=token)
        assert r.status_code == 201 and r.get_json()["source"] == "manual"
        _problem(api.post(f"/projects/{pid}/resources", {"identity_id": b, "resource_type": "orders", "value": "1"},
                          token=token), 409, "resource_taken")
        rid = r.get_json()["id"]
        moved = api.patch(f"/projects/{pid}/resources/{rid}", {"identity_id": b}, token=token).get_json()
        assert moved["identity_id"] == b
        anon = api.get(f"/projects/{pid}/identities", token=token).get_json()["items"][0]["id"]
        _problem(api.post(f"/projects/{pid}/resources", {"identity_id": anon, "resource_type": "orders", "value": "7"},
                          token=token), 422, "anonymous_identity")
        assert api.delete(f"/projects/{pid}/resources/{rid}", token=token).status_code == 204

    def test_discovery_assigns_unique_objects_and_flags_shared_ones(self, ctx):
        api, token, pid, ops = ctx
        _verify(api, token, pid)
        a = _add(api, token, pid, name="Alice", auth_type="bearer", credential={"token": "tok-alice-0123456789"}).get_json()["id"]
        b = _add(api, token, pid, name="Bob", auth_type="bearer", credential={"token": "tok-bob-0123456789xx"}).get_json()["id"]
        r = api.post(f"/projects/{pid}/resources/discover", token=token).get_json()
        assert r["created"] == 3 and r["ambiguous"] == [{"resource_type": "orders", "value": "99"}]
        owners = {(x["value"], x["identity_id"]) for x in api.get(f"/projects/{pid}/resources", token=token).get_json()["items"]}
        assert owners == {("1", a), ("2", a), ("3", b)}
        only_bob = api.get(f"/projects/{pid}/resources?identity_id={b}", token=token).get_json()["items"]
        assert [x["value"] for x in only_bob] == ["3"]

    def test_discovery_needs_identities(self, ctx):
        api, token, pid, ops = ctx
        _verify(api, token, pid)
        _problem(api.post(f"/projects/{pid}/resources/discover", token=token), 409, "nothing_to_discover")
