"""Fase 3: proyectos y verificación de propiedad."""

from __future__ import annotations

import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import text

from app import create_app
from app import verification as verif
from app.config import Config
from app.routes import projects as projects_routes
from app.security.safe_http import SafeClient, Target

from .conftest import Api


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    assert r.mimetype == "application/problem+json"
    if code:
        assert r.get_json()["code"] == code, r.get_json()
    return r.get_json()


@pytest.fixture
def analyst(api, make_account):
    user = make_account()
    return user, api.token(user)


def _create(api, token, base_url=None, name="Mi API"):
    base_url = base_url or f"https://api-{uuid.uuid4().hex[:8]}.example.com/v1"
    return api.post("/projects", {"name": name, "base_url": base_url}, token=token)


def _events(owner_engine, event_type, project_id):
    with owner_engine.connect() as c:
        return c.execute(text("SELECT detail FROM platform.security_events WHERE event_type = :t AND project_id = :p "
                              "ORDER BY id"), {"t": event_type, "p": project_id}).scalars().all()


# --- Crear ---------------------------------------------------------------------------

class TestCreate:
    def test_create_starts_pending_with_a_summary(self, api, analyst, owner_engine):
        user, token = analyst
        r = _create(api, token, "https://API.Example-Test.com:443/v1/")
        assert r.status_code == 201
        body = r.get_json()
        assert body["host"] == "api.example-test.com" and body["base_url"] == "https://api.example-test.com/v1"
        assert body["verification"]["status"] == "pending" and body["is_lab"] is False
        assert body["summary"] == {"open_findings": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
                                                     "total": 0}, "last_run": None, "concluded": False}
        assert len(_events(owner_engine, "project_created", body["id"])) == 1

    def test_terms_are_required(self, api, make_account):
        user = make_account(terms=False)
        _problem(_create(api, api.token(user)), 409, "terms_required")

    @pytest.mark.parametrize("url, reason", [
        ("http://localhost:5000", "local_name"),
        ("http://api.internal/", "local_name"),
        ("http://vampi-vulnerable:5000", "local_name"),     # destino de laboratorio con el modo apagado
        ("http://10.0.0.8/", "private_address"),
        ("http://169.254.169.254/latest/", "private_address"),
        ("http://[::1]:8080/", "private_address"),
        ("http://user:clave@api.example.com/", "userinfo_in_url"),
        ("ftp://api.example.com/", "invalid_url"),
        ("https://api.example.com/?debug=1", "query_or_fragment"),
    ])
    def test_forbidden_destinations(self, api, analyst, url, reason):
        body = _problem(_create(api, analyst[1], url), 422, "destination_not_allowed")
        assert body["reason"] == reason

    def test_unknown_fields_are_rejected(self, api, analyst):
        r = api.post("/projects", {"name": "x", "base_url": "https://a.example.com", "is_lab": True},
                     token=analyst[1])
        _problem(r, 422, "validation_error")


# --- Aislamiento -----------------------------------------------------------------------------

class TestIsolation:
    def test_list_shows_only_own_projects(self, api, make_account):
        a, b = make_account(), make_account()
        ta, tb = api.token(a), api.token(b)
        mine = _create(api, ta).get_json()["id"]
        _create(api, tb)
        ids = [p["id"] for p in api.get("/projects", token=ta).get_json()["items"]]
        assert mine in ids and len(ids) == 1

    @pytest.mark.parametrize("method, suffix, body", [
        ("GET", "", None), ("PATCH", "", {"name": "robado"}), ("DELETE", "", {"confirm_name": "Mi API"}),
        ("GET", "/verification", None), ("POST", "/verification/check", {"method": "dns"}),
    ])
    def test_foreign_project_is_404(self, api, make_account, method, suffix, body):
        owner, intruder = make_account(), make_account()
        pid = _create(api, api.token(owner)).get_json()["id"]
        r = api.request(method, f"/projects/{pid}{suffix}", json=body, token=api.token(intruder))
        _problem(r, 404, "not_found")

    def test_admin_does_not_see_project_content(self, api, make_account):
        owner, admin = make_account(), make_account(role="admin")
        pid = _create(api, api.token(owner)).get_json()["id"]
        _problem(api.get(f"/projects/{pid}", token=api.token(admin)), 404)


# --- Editar y borrar ----------------------------------------------------------------------------

class TestUpdateDelete:
    def test_changing_the_host_loses_the_verification(self, api, analyst, owner_engine):
        user, token = analyst
        pid = _create(api, token, "https://uno.example.com").get_json()["id"]
        with owner_engine.begin() as c:  # verificado "a mano" (la verificación real se prueba aparte)
            c.execute(text("UPDATE platform.projects SET verification_status = 'verified', verification_method = 'dns', "
                           "verified_at = now(), verified_host = host WHERE id = :p"), {"p": pid})
        same = api.patch(f"/projects/{pid}", {"base_url": "https://uno.example.com/v2", "name": "Nuevo"}, token=token)
        assert same.get_json()["verification"]["status"] == "verified" and same.get_json()["name"] == "Nuevo"
        other = api.patch(f"/projects/{pid}", {"base_url": "https://dos.example.com"}, token=token)
        assert other.get_json()["verification"]["status"] == "pending"
        assert _events(owner_engine, "verification_lost", pid) == [{"reason": "host_changed"}]

    def test_delete_needs_the_written_name_and_no_active_run(self, api, analyst, owner_engine):
        user, token = analyst
        pid = _create(api, token, name="Producción").get_json()["id"]
        _problem(api.delete(f"/projects/{pid}", json={"confirm_name": "produccion"}, token=token), 422,
                 "confirmation_mismatch")
        with owner_engine.begin() as c:
            run = c.execute(text("INSERT INTO platform.runs (project_id, created_by, config) VALUES (:p, :u, '{}') "
                                 "RETURNING id"), {"p": pid, "u": user.id}).scalar_one()
        _problem(api.delete(f"/projects/{pid}", json={"confirm_name": "Producción"}, token=token), 409, "active_runs")
        with owner_engine.begin() as c:
            c.execute(text("UPDATE platform.runs SET status = 'cancelled', end_reason = 'cancelled_by_user', "
                           "finished_at = now() WHERE id = :r"), {"r": run})
        assert api.delete(f"/projects/{pid}", json={"confirm_name": "Producción"}, token=token).status_code == 204
        _problem(api.get(f"/projects/{pid}", token=token), 404)
        assert len(_events(owner_engine, "project_deleted", pid)) == 1


# --- Verificación ------------------------------------------------------------------------------------

class TestVerification:
    def test_instructions(self, api, analyst):
        token = analyst[1]
        pid = _create(api, token, "https://api.example.com:8443/v1").get_json()["id"]
        body = api.get(f"/projects/{pid}/verification", token=token).get_json()
        code = body["code"]
        assert body["methods"]["file"] == {"url": "https://api.example.com:8443/.well-known/kotaro-verification.txt",
                                           "content": code}
        assert body["methods"]["dns"] == {"name": "api.example.com", "type": "TXT",
                                          "value": f"kotaro-verification={code}"}
        assert body["methods"]["lab"] == {"available": False}

    def test_dns_verification(self, app, api, analyst, owner_engine):
        token = analyst[1]
        pid = _create(api, token).get_json()["id"]
        code = api.get(f"/projects/{pid}/verification", token=token).get_json()["code"]
        app.extensions["kotaro.txt_resolver"] = lambda name: ["v=spf1 -all", "kotaro-verification=otro"]
        try:
            body = _problem(api.post(f"/projects/{pid}/verification/check", {"method": "dns"}, token=token), 422,
                            "verification_failed")
            assert (body["reason"], body["found"]) == ("content_mismatch", "kotaro-verification=otro")
            app.extensions["kotaro.txt_resolver"] = lambda name: [f"kotaro-verification={code}"]
            r = api.post(f"/projects/{pid}/verification/check", {"method": "dns"}, token=token)
        finally:
            app.extensions.pop("kotaro.txt_resolver")
        assert r.status_code == 200 and r.get_json()["verification"]["method"] == "dns"
        assert len(_events(owner_engine, "project_verified", pid)) == 1

    def test_file_check_never_reaches_a_private_address(self, api, analyst, owner_engine, monkeypatch):
        # El dominio del usuario apunta (o un DNS malicioso lo hace apuntar) a la red interna.
        token = analyst[1]
        pid = _create(api, token).get_json()["id"]
        monkeypatch.setattr(projects_routes, "SafeClient",
                            lambda target, on_block: SafeClient(target, resolver=lambda h, p: ["10.1.2.3"],
                                                                on_block=on_block))
        body = _problem(api.post(f"/projects/{pid}/verification/check", {"method": "file"}, token=token), 422,
                        "verification_failed")
        assert (body["reason"], body["found"]) == ("blocked_destination", "private_address")
        blocked = _events(owner_engine, "destination_blocked", pid)
        assert blocked == [{"reason": "private_address", "during": "verification"}]
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT host_hmac IS NOT NULL FROM platform.security_events "
                                  "WHERE event_type = 'destination_blocked' AND project_id = :p"), {"p": pid}).scalar_one()

    def test_lab_method_is_refused_outside_lab_mode(self, api, analyst):
        token = analyst[1]
        pid = _create(api, token).get_json()["id"]
        body = _problem(api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token), 422)
        assert body["reason"] == "lab_not_allowed"


class _VerifyHandler(BaseHTTPRequestHandler):
    code = ""

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        if self.path == verif.WELL_KNOWN_PATH:
            body, status = (self.code + "\n").encode(), 200
        else:
            body, status = b"no", 404
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_file_verification_logic():
    httpd = HTTPServer(("127.0.0.1", 0), _VerifyHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    authority = f"127.0.0.1:{httpd.server_address[1]}"
    client = SafeClient(Target(authority, lab=True))
    try:
        _VerifyHandler.code = "codigo-correcto"
        assert verif.check_file(f"http://{authority}", authority, "codigo-correcto", client).ok
        bad = verif.check_file(f"http://{authority}", authority, "otro-codigo", client)
        assert (bad.ok, bad.reason, bad.found) == (False, "content_mismatch", "codigo-correcto")
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_dns_not_applicable_to_ip_hosts():
    assert verif.check_dns("93.184.216.34", "x", lambda n: []).reason == "dns_not_applicable"


# --- Modo laboratorio -----------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def lab_client(config):
    lab = Config(**{**config.__dict__, "lab_mode": True, "lab_targets": ("vampi-vulnerable:5000",)})
    app = create_app(lab)
    yield app.test_client()
    app.extensions["kotaro.engine"].dispose()


def test_lab_project_flow(lab_client, make_account, owner_engine):
    api = Api(lab_client)
    user = make_account()
    token = api.token(user)
    r = _create(api, token, "http://vampi-vulnerable:5000")
    assert r.status_code == 201 and r.get_json()["is_lab"] is True
    pid = r.get_json()["id"]
    assert api.get(f"/projects/{pid}/verification", token=token).get_json()["methods"]["lab"] == {"available": True}
    _problem(api.post(f"/projects/{pid}/verification/check", {"method": "file"}, token=token), 422)
    ok = api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token)
    assert ok.status_code == 200 and ok.get_json()["verification"] == {
        "status": "verified", "method": "lab", "verified_at": ok.get_json()["verification"]["verified_at"]}
    # Un proyecto de laboratorio no puede apuntar a un destino público, ni al revés.
    _problem(api.patch(f"/projects/{pid}", {"base_url": "https://api.example.com"}, token=token), 422, "lab_mismatch")
    # Otros destinos privados siguen prohibidos aunque el modo esté activo.
    _problem(_create(api, token, "http://nginx:8443"), 422, "destination_not_allowed")
