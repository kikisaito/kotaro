"""Fase 7: los siete módulos propios contra una API falsa vulnerable y otra segura.

Los módulos se prueban con un RunContext real (límites, throttle, sesiones,
re-login) sobre un cliente HTTP falso: no hace falta red ni base de datos
para decidir si cada detección aparece donde debe y solo donde debe.
"""

from __future__ import annotations

import json
import re
import uuid
import warnings
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest

from app.engine.auth import LoginOperation
from app.engine.modules import MODULES
from app.engine.runner import CellResult, Identity, OperationInfo, RunContext
from app.engine.settings import EngineSettings
from app.security.safe_http import Response

BASE = "http://api.lab:5000"
WEAK = "random"
STRONG = "z" * 48


# --- API falsa ------------------------------------------------------------------------------

class FakeApi:
    """Una API pequeña de libros con usuarios. `secure=False` reproduce los fallos típicos de VAmPI."""

    def __init__(self, secure: bool):
        self.secure = secure
        self.secret = STRONG if secure else WEAK
        self.users = {"ana": {"password": "clave-ana", "admin": False}, "beto": {"password": "clave-beto", "admin": False},
                      "root": {"password": "clave-root", "admin": True}}
        self.books = {"b-ana": "ana", "b-beto": "beto"}
        self.failed_logins = 0
        self.hits = 0
        self.created: list[str] = []
        self.deleted: list[str] = []

    def token(self, user: str) -> str:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return jwt.encode({"sub": user}, self.secret, algorithm="HS256")

    def _user(self, headers) -> str | None:
        auth = headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                return jwt.decode(auth[7:], self.secret, algorithms=["HS256"])["sub"]
        except jwt.PyJWTError:
            return None

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None) -> Response:
        parts = urlsplit(url)
        path, query = parts.path, parse_qs(parts.query)
        user = self._user(headers)
        self.hits += 1
        base = {"content-type": "application/json"}
        if self.secure:
            base |= {"x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
                     "strict-transport-security": "max-age=63072000", "server": "api"}
        else:
            base |= {"server": "Werkzeug/2.2.2 Python/3.11"}
            if headers.get("Origin"):
                base |= {"access-control-allow-origin": headers["Origin"], "access-control-allow-credentials": "true"}

        def reply(status, payload=None, extra=None):
            return Response(status, {**base, **(extra or {})}, json.dumps(payload or {}).encode(), url)

        if self.secure and self.hits > 25 and method == "GET" and path == "/books":
            return reply(429, {"detail": "demasiadas peticiones"}, {"retry-after": "1"})
        if self.secure and body and len(body) > 1024 * 1024:
            return reply(413)

        if method == "POST" and path == "/login":
            data = json.loads(body or b"{}")
            u = self.users.get(data.get("username"))
            if u and u["password"] == data.get("password"):
                return reply(200, {"auth_token": self.token(data["username"])})
            self.failed_logins += 1
            if self.secure and self.failed_logins > 5:
                return reply(429)
            return reply(401, {"detail": "credenciales inválidas"})
        if method == "GET" and path == "/":
            return reply(200, {"ok": True})
        if method == "GET" and path == "/books":
            if self.secure and user is None:
                return reply(401)
            if not self.secure and "title" in query and "'" in query["title"][0]:
                title = query["title"][0]
                if re.search(r"' OR '1'='1$", title):
                    return reply(200, [{"id": b, "title": "t"} for b in self.books])
                if re.search(r"' AND '1'='2$", title):
                    return reply(200, [])
                return reply(500, {"error": 'sqlite3.OperationalError: unrecognized token: "\'"'})
            raw = query.get("limit", ["10"])[0]
            limit = int(raw) if raw.isdigit() else 10
            if self.secure:
                limit = min(limit, 100)
            items = [{"id": f"x{i}", "title": "t"} for i in range(min(limit, 1500))]
            return reply(200, items)
        m = re.fullmatch(r"/books/([^/]+)", path)
        if method == "GET" and m:
            owner = self.books.get(m.group(1))
            if owner is None:
                return reply(404)
            if user is None and self.secure:
                return reply(401)
            if self.secure and user != owner and not self.users[user]["admin"]:
                return reply(404)
            payload = {"id": m.group(1), "title": "t", "owner": owner}
            if not self.secure:
                payload["owner_password_hash"] = "$2b$12$abc"
            return reply(200, payload)
        if method == "POST" and path == "/users":
            if self.secure:
                if user is None:
                    return reply(401)
                data = {k: v for k, v in json.loads(body or b"{}").items() if k in ("username", "email")}
            else:
                data = json.loads(body or b"{}")
            uid = f"u-{len(self.created)}"
            self.created.append(uid)
            return reply(201, {"id": uid, **data}, {"location": f"/users/{uid}"})
        if method == "DELETE" and path.startswith("/users/"):
            self.deleted.append(path)
            return reply(204)
        if method == "DELETE" and path == "/admin/cache":
            if self.secure and (user is None or not self.users[user]["admin"]):
                return reply(403)
            return reply(204)
        if method == "POST" and path == "/":
            if not self.secure:
                return reply(500, {"error": 'Traceback (most recent call last):\n  File "/app/api.py", line 3'})
            return reply(400, {"detail": "JSON inválido"})
        return reply(404, {"detail": "no existe"})


class FakeClient:
    def __init__(self, api):
        self.api = api
        self.calls: list[tuple[str, str]] = []

    def request(self, method, url, *, headers=None, body=None, max_bytes=64 * 1024, follow_redirects=False, **_):
        self.calls.append((method, url))
        return self.api(method, url, headers or {}, body)


class Ctx(RunContext):
    """RunContext sin base de datos: la cancelación nunca llega y los recursos creados se anotan en memoria."""

    def execute(self, sql, params=None):
        return []

    def track_created(self, operation, location, identity):
        rid = uuid.uuid4()
        self.created[rid] = identity
        self.tracked = [*getattr(self, "tracked", []), location]
        return rid


# --- Escenario -------------------------------------------------------------------------------

def op(method, path, policy, *, params=(), resource=None, request=None, response=None):
    return OperationInfo(id=uuid.uuid4(), method=method, path=path, normalized_path=path, policy=policy,
                         owner_field=None, resource_parameters=[{"name": resource, "type": "book"}] if resource else [],
                         parameters=list(params), security=None,
                         schemas={"request": {"application/json": request} if request else {},
                                  "responses": {"200": {"application/json": response}} if response else {}})


BOOK = {"type": "object", "properties": {"id": {"type": "string"}, "title": {"type": "string"}, "owner": {"type": "string"}}}
OPERATIONS = [
    op("POST", "/login", "public"),
    op("GET", "/books", "authenticated", params=[{"name": "title", "in": "query"}, {"name": "limit", "in": "query"}],
       response={"type": "array", "items": BOOK}),
    op("GET", "/books/{book_id}", "owner_or_admin", params=[{"name": "book_id", "in": "path"}], resource="book_id",
       response=BOOK),
    op("POST", "/users", "authenticated",
       request={"type": "object", "required": ["username", "email"],
                "properties": {"username": {"type": "string"}, "email": {"type": "string", "format": "email"}}}),
    op("DELETE", "/admin/cache", "admin_only"),
]


def identity(name, role="user", anonymous=False):
    if anonymous:
        return Identity(uuid.uuid4(), "anónima", "anonymous", "none", None, None, {}, anonymous=True)
    return Identity(uuid.uuid4(), name, role, "login", None, LoginOperation("POST", BASE + "/login"),
                    {"username": name, "password": f"clave-{name}"})


def make_ctx(api, *, base=BASE, modules=None):
    run = {"id": uuid.uuid4(), "number": 1,
           "config": {"modules": modules or list(MODULES), "confirmed_risk": True,
                      "limits": {"rps": 20, "max_requests": 5000, "max_minutes": 30}}}
    project = {"id": uuid.uuid4(), "host": "api.lab:5000", "base_url": base}
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s

    settings = EngineSettings("h", 5432, "d", "u", "p", b"k" * 32, b"h" * 32)
    ctx = Ctx(None, settings, run, project, FakeClient(api), clock=lambda: clock["t"], sleep=sleep)
    ana, beto, root = identity("ana"), identity("beto"), identity("root", role="admin")
    ctx.identities = [identity("", anonymous=True), ana, beto, root]
    ctx.operations = list(OPERATIONS)
    ctx.resources = [{"resource_type": "book", "value": "b-ana", "identity_id": ana.id},
                     {"resource_type": "book", "value": "b-beto", "identity_id": beto.id}]
    return ctx


def run_module(api, name, **kw) -> tuple[Ctx, list[CellResult]]:
    ctx = make_ctx(api, **kw)
    module = MODULES[name]
    assert module.requirements(ctx) is None
    results = []
    for cell in module.plan(ctx):
        result = module.evaluate(ctx, cell)
        results.append(result)
        for d in result.detections:
            ctx.detections.append({**d, "module": name})
    return ctx, results


def types(ctx) -> set[str]:
    return {d["finding_type"] for d in ctx.detections}


@pytest.fixture
def vulnerable():
    return FakeApi(secure=False)


@pytest.fixture
def secure():
    return FakeApi(secure=True)


# --- Pruebas ---------------------------------------------------------------------------------

def test_all_modules_registered_and_risk_flags():
    assert set(MODULES) == {"authentication", "configuration", "object_access", "function_access",
                            "properties", "resource_consumption", "sql_injection", "zap", "nuclei"}
    assert {n for n, m in MODULES.items() if m.risky} == {"function_access", "properties", "resource_consumption",
                                                          "sql_injection", "zap", "nuclei"}


def test_authentication_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "authentication")
    assert {"authentication.no_auth_required", "authentication.weak_token_secret"} <= types(ctx)


def test_authentication_secure(secure):
    ctx, results = run_module(secure, "authentication")
    assert types(ctx) == set()
    assert all(r.verdict == "pass" for r in results)


def test_authentication_tampered_signature_accepted(vulnerable):
    """Una API que no verifica la firma: rechaza sin token pero acepta uno alterado."""
    original = vulnerable.__call__

    def lax(method, url, headers, body):
        auth = headers.get("Authorization", "")
        if urlsplit(url).path.startswith("/books") and (auth.count(".") != 2 or "kotaro" in auth):
            return Response(401, {}, b"{}", url)
        if auth.count(".") == 2:
            payload = jwt.decode(auth[7:], options={"verify_signature": False})
            headers = {**headers, "Authorization": "Bearer " + vulnerable.token(payload["sub"])}
        return original(method, url, headers, body)

    ctx, _ = run_module(lax, "authentication")
    found = [d for d in ctx.detections if d["finding_type"] == "authentication.invalid_token_accepted"]
    assert found and "firma alterada" in found[0]["title"]
    assert found[0]["evidence"]["request"]["headers"]["Authorization"] == "[enmascarado]"


def test_weak_secret_evidence_never_reveals_the_secret(vulnerable):
    ctx, _ = run_module(vulnerable, "authentication")
    weak = next(d for d in ctx.detections if d["finding_type"] == "authentication.weak_token_secret")
    assert WEAK not in json.dumps(weak["evidence"])


def test_configuration_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "configuration")
    assert {"configuration.missing_header.content_type_options", "configuration.server_banner",
            "configuration.cors_permissive", "configuration.verbose_errors", "configuration.no_tls"} <= types(ctx)


def test_configuration_secure(secure):
    ctx, results = run_module(secure, "configuration", base="https://api.lab:5000")
    assert types(ctx) == set()
    assert all(r.verdict == "pass" for r in results)


def test_object_access_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "object_access")
    found = [d for d in ctx.detections if d["finding_type"] == "object_access.foreign_resource_read"]
    assert found
    # el admin con owner_or_admin no cuenta como BOLA
    assert all("root" not in d["evidence"]["note"].split(" lee")[0] for d in found)


def test_object_access_secure(secure):
    ctx, results = run_module(secure, "object_access")
    assert types(ctx) == set()
    assert {r.verdict for r in results} == {"pass"}


def test_object_access_needs_two_identities(vulnerable):
    ctx = make_ctx(vulnerable)
    ctx.identities = ctx.identities[:2]
    assert MODULES["object_access"].requirements(ctx)


def test_function_access_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "function_access")
    found = [d for d in ctx.detections if d["finding_type"] == "function_access.admin_operation_allowed"]
    assert len(found) == 3          # anónima, ana y beto; root es admin y no se prueba
    assert found[0]["severity"] == "critical"


def test_function_access_secure(secure):
    ctx, _ = run_module(secure, "function_access")
    assert types(ctx) == set()


def test_properties_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "properties")
    assert {"properties.undeclared_field_exposed", "properties.mass_assignment"} <= types(ctx)
    exposed = next(d for d in ctx.detections if d["finding_type"] == "properties.undeclared_field_exposed")
    assert exposed["severity"] == "high"          # el campo se llama *_hash
    assert ctx.tracked == ["/users/u-0"]          # lo creado se anota para borrarlo


def test_properties_secure(secure):
    ctx, _ = run_module(secure, "properties")
    assert types(ctx) == set()


def test_resource_consumption_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "resource_consumption")
    assert {"resource_consumption.no_rate_limit", "resource_consumption.login_no_rate_limit",
            "resource_consumption.no_body_limit", "resource_consumption.unbounded_pagination"} <= types(ctx)


def test_resource_consumption_secure(secure):
    ctx, _ = run_module(secure, "resource_consumption")
    assert types(ctx) == set()


def test_resource_consumption_uses_invented_user(vulnerable):
    ctx, _ = run_module(vulnerable, "resource_consumption")
    login = next(d for d in ctx.detections if d["finding_type"] == "resource_consumption.login_no_rate_limit")
    sent = json.loads(login["evidence"]["request"]["body"])
    assert sent["username"].startswith("kotaro-probe-") and sent["username"] not in vulnerable.users


def test_sql_injection_vulnerable(vulnerable):
    ctx, _ = run_module(vulnerable, "sql_injection")
    found = [d for d in ctx.detections if d["finding_type"].startswith("sql_injection.")]
    assert [d["finding_type"] for d in found] == ["sql_injection.error_based"]
    assert "title" in found[0]["title"]


def test_sql_injection_boolean_based(vulnerable):
    """Si la API oculta el error (sin 500 ni firma), la diferencia booleana sigue delatándola."""
    original = vulnerable.__call__

    def quiet(method, url, headers, body):
        r = original(method, url, headers, body)
        return Response(200, r.headers, b"[]", url) if r.status == 500 else r

    ctx, _ = run_module(quiet, "sql_injection")
    assert "sql_injection.boolean_based" in types(ctx)


def test_sql_injection_secure(secure):
    ctx, _ = run_module(secure, "sql_injection")
    assert types(ctx) == set()


def test_modules_respect_rate_limit(vulnerable):
    """Todas las peticiones pasan por el throttle de la ejecución (20 por segundo como máximo)."""
    ctx, _ = run_module(vulnerable, "resource_consumption")
    assert ctx.requests_sent >= 30
    assert ctx._clock() >= (ctx.requests_sent - 1) / 20 - 1e-6


def test_evidence_masks_tokens_in_bodies(vulnerable):
    from app.engine.modules._util import evidence
    token = vulnerable.token("ana")
    ev = evidence("GET", "/x", Response(200, {"set-cookie": "s=1"}, json.dumps({"t": token}).encode(), "u"),
                  request_headers={"Authorization": f"Bearer {token}"})
    assert token not in json.dumps(ev)
    assert "set-cookie" not in ev["response"]["headers"]


def test_undeclared_fields_follow_the_schema_nesting():
    """VAmPI envuelve la lista en {"Books": [...]}: los campos se comparan en su nivel, no con el de arriba."""
    from app.engine.modules.properties import _undeclared_fields
    schema = {"type": "object", "properties": {"Books": {"type": "array", "items": BOOK}}}
    payload = {"Books": [{"id": "1", "title": "t", "owner": "a"}, {"id": "2", "title": "t", "owner": "b", "secret": "x"}]}
    assert _undeclared_fields(payload, schema) == ["Books[].secret"]
    assert _undeclared_fields({"Books": [], "debug": 1}, schema) == ["debug"]
    open_schema = {"type": "object", "properties": {"a": {}}, "additionalProperties": True}
    assert _undeclared_fields({"a": 1, "b": 2}, open_schema) == []   # sin esquema cerrado no se juzga


def test_login_is_not_treated_as_a_creation(vulnerable):
    ctx = make_ctx(vulnerable)
    cells = list(MODULES["properties"].plan(ctx))
    assert all(c.operation.path != "/login" for c in cells)


def test_every_emitted_finding_type_is_in_the_catalog():
    """La fase 9 convierte las detecciones en hallazgos por su tipo: todos deben existir en el catálogo."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    catalog = set(re.findall(r"\('([a-z_]+\.[a-z_.]+)'", (root / "migrations/sql/0005_catalogo.sql").read_text("utf-8")))
    emitted = set()
    for f in (root / "app/engine/modules").glob("*.py"):
        emitted |= set(re.findall(r'"((?:%s)\.[a-z_.]+)"' % "|".join(MODULES), f.read_text("utf-8")))
    assert emitted and emitted <= catalog, emitted - catalog


def test_login_that_answers_200_on_failure_is_still_probed(vulnerable):
    """VAmPI responde 200 {"status": "fail"} a un login fallido: hay que seguir intentando, no parar al primero."""
    original = vulnerable.__call__
    attempts = []

    def lax(method, url, headers, body):
        if method == "POST" and urlsplit(url).path == "/login" and b"kotaro-probe-" in (body or b""):
            attempts.append(1)
            return Response(200, {"content-type": "application/json"}, b'{"status": "fail"}', url)
        return original(method, url, headers, body)

    ctx, results = run_module(lax, "resource_consumption")
    assert len(attempts) == 12
    assert "resource_consumption.login_no_rate_limit" in types(ctx)


def test_mass_assignment_rejection_must_be_caused_by_the_protected_fields(secure):
    """Un alta rechazada solo es pass si el mismo alta sin campos protegidos se acepta (y no, p. ej., por duplicado)."""
    original = secure.__call__

    def always_conflict(method, url, headers, body):
        if method == "POST" and urlsplit(url).path == "/users":
            return Response(409, {"content-type": "application/json"}, b'{"detail": "ya existe"}', url)
        return original(method, url, headers, body)

    _, results = run_module(always_conflict, "properties")
    verdicts = [r.verdict for r in results if "alta" in (r.observed or "")]
    assert verdicts == ["skipped"]

    def rejects_admin(method, url, headers, body):
        if method == "POST" and urlsplit(url).path == "/users" and b'"admin"' in (body or b""):
            return Response(422, {"content-type": "application/json"}, b'{"detail": "campo no permitido"}', url)
        return original(method, url, headers, body)

    _, results = run_module(rejects_admin, "properties")
    assert [r.verdict for r in results if "sin ellos" in (r.observed or "")] == ["pass"]
