"""Fase 6: ejecuciones (cola, worker, límites, cancelación, re-verificación, identidades y limpieza)."""

from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import psycopg
import pytest
from sqlalchemy import text

from app import create_app
from app.config import Config
from app.engine.modules import MODULES
from app.engine.runner import Cell, CellResult, Module, Runner
from app.engine.settings import EngineSettings
from app.worker import Worker

from .conftest import Api


# --- API falsa con estado ------------------------------------------------------------------

class Fake(BaseHTTPRequestHandler):
    valid_token: str | None = None
    issued = 0
    deletes: list[str] = []
    delete_fail = False
    login_fail = False
    login_status = 401
    deny_path: str | None = None

    def log_message(self, *a):
        pass

    def _send(self, status, body=None, headers=None):
        data = json.dumps(body or {}).encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/":
            return self._send(200, {"ok": True}, {"Server": "FakeServer/1.2"})
        if Fake.deny_path and self.path == Fake.deny_path:
            return self._send(401)
        if self.path == "/me":
            ok = Fake.valid_token and self.headers.get("Authorization") == f"Bearer {Fake.valid_token}"
            return self._send(200 if ok else 401)
        return self._send(404)

    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/login":
            if Fake.login_fail:
                return self._send(Fake.login_status)
            Fake.issued += 1
            Fake.valid_token = f"tok-{Fake.issued}-0123456789"
            return self._send(200, {"access_token": Fake.valid_token})
        if self.path == "/items":
            return self._send(201, {"id": 7}, {"Location": "/items/7"})
        return self._send(404)

    def do_DELETE(self):  # noqa: N802
        Fake.deletes.append(self.path)
        self._send(500 if Fake.delete_fail else 204)


SPEC = json.dumps({"openapi": "3.0.3", "info": {"title": "f", "version": "1"}, "security": [{"b": []}],
                   "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
                   "paths": {"/login": {"post": {"security": [], "responses": {"200": {"description": "ok"}}}},
                             "/me": {"get": {"responses": {"200": {"description": "ok"}}}},
                             "/items": {"post": {"responses": {"201": {"description": "ok"}}}}}}).encode()


@pytest.fixture(scope="module")
def fake():
    httpd = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def _reset_fake():
    Fake.valid_token, Fake.issued, Fake.deletes, Fake.delete_fail, Fake.login_fail = None, 0, [], False, False
    Fake.deny_path = None
    Fake.login_status = 401


@pytest.fixture(autouse=True)
def _empty_queue(owner_engine):
    """La cola es global: el worker toma la ejecución más antigua de cualquier proyecto.
    Cada prueba empieza con la cola vacía (lo que dejaron otras pruebas se cierra)."""
    with owner_engine.begin() as c:
        c.execute(text("UPDATE platform.runs SET status = 'cancelled', end_reason = 'cancelled_by_user', "
                       "finished_at = now() WHERE status = 'queued'"))
        c.execute(text("UPDATE platform.runs SET status = 'failed', end_reason = 'worker_lost', "
                       "finished_at = now() WHERE status = 'running'"))


@pytest.fixture(scope="module")
def lab_app(config, fake):
    app = create_app(Config(**{**config.__dict__, "lab_mode": True, "lab_targets": (fake,)}))
    yield app
    app.extensions["kotaro.engine"].dispose()


@pytest.fixture
def settings(config, fake):
    return EngineSettings(db_host=config.db_host, db_port=config.db_port, db_name=config.db_name,
                          db_user="platform_worker", db_password=os.environ["PLATFORM_WORKER_DB_PASSWORD"],
                          data_key=config.data_encryption_keys[1], audit_hmac_key=config.audit_hmac_key,
                          lab_mode=True, lab_targets=(fake,), worker_name="test-worker")


@pytest.fixture
def worker_conn(settings):
    conn = psycopg.connect(host=settings.db_host, port=settings.db_port, dbname=settings.db_name,
                           user=settings.db_user, password=settings.db_password)
    yield conn
    conn.close()


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept += seconds
        self.now += seconds


class Probe(Module):
    """Módulo falso: `requests` GET /me por celda, como cada identidad no anónima (una celda por identidad)."""

    name = "authentication"   # un nombre de módulo válido para la tabla results

    def __init__(self, requests=1, risky=False, on_cell=None, create=False):
        self.requests, self.risky, self.on_cell, self.create = requests, risky, on_cell, create

    def plan(self, ctx):
        for identity in ctx.identities:
            if not identity.anonymous:
                yield Cell(self.name, None, identity)

    def evaluate(self, ctx, cell):
        if self.on_cell:
            self.on_cell(ctx, cell)
        if self.create:
            op = next(o for o in ctx.operations if o.path == "/items")
            ctx.track_created(op, "/items/7", cell.identity)
            ctx.request("POST", "/items", cell.identity, body=b"{}", headers={"Content-Type": "application/json"})
        statuses = [ctx.request("GET", "/me", cell.identity).status for _ in range(self.requests)]
        return CellResult("pass" if all(s == 200 for s in statuses) else "fail", "200", str(statuses))


@pytest.fixture
def project(lab_app, fake, make_account):
    """Proyecto de laboratorio verificado, con contrato, políticas confirmadas y una identidad con login."""
    from app.security.ratelimit import limiter
    with lab_app.app_context():
        limiter.reset()
    api = Api(lab_app.test_client())
    user = make_account()
    token = api.token(user)
    pid = api.post("/projects", {"name": "Fake", "base_url": f"http://{fake}"}, token=token).get_json()["id"]
    api.request("POST", f"/projects/{pid}/contracts", data=SPEC, content_type="application/json", token=token)
    ops = {(o["method"], o["path"]): o["id"] for o in api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]}
    api.patch(f"/projects/{pid}/operations", {"operation_ids": list(ops.values()), "policy": "authenticated"}, token=token)
    api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token)
    api.post(f"/projects/{pid}/identities", {"name": "Ana", "auth_type": "login", "login_operation_id": ops[("POST", "/login")],
                                             "credential": {"username": "ana", "password": "una-clave-larga-123"}},
             token=token)
    return api, token, pid


def _run(api, token, pid, modules=("configuration",), **limits):
    return api.post(f"/projects/{pid}/runs", {"modules": list(modules), "limits": limits or {}}, token=token)


def _execute(worker_conn, settings, modules, clock=None):
    clock = clock or FakeClock()
    worker = Worker(lambda: worker_conn, runner_factory=None, name="test-worker")
    run_id = worker.claim()
    assert run_id is not None
    return Runner(worker_conn, settings, modules, clock=clock, sleep=clock.sleep).execute(run_id), clock


def _status(api, token, pid, number=1):
    body = api.get(f"/projects/{pid}/runs/{number}", token=token).get_json()
    return body["status"], body["end_reason"]


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    if code:
        assert r.get_json()["code"] == code, r.get_json()
    return r.get_json()


# --- Encolar --------------------------------------------------------------------------------

class TestQueue:
    def test_run_needs_a_verified_project(self, api, make_account):
        token = api.token(make_account())
        pid = api.post("/projects", {"name": "x", "base_url": "https://x.example.com"}, token=token).get_json()["id"]
        _problem(_run(api, token, pid), 409, "project_not_verified")

    def test_queue_one_active_run_per_project(self, project):
        api, token, pid = project
        r = _run(api, token, pid)
        assert r.status_code == 201 and r.get_json()["status"] == "queued" and r.get_json()["number"] == 1
        _problem(_run(api, token, pid), 409, "run_active")

    @pytest.mark.parametrize("body, code", [
        ({"modules": ["no_existe"]}, "unknown_modules"),
        ({"modules": ["configuration"], "limits": {"rps": 50}}, "validation_error"),
        ({"modules": ["configuration"], "limits": {"max_requests": 10000}}, "validation_error"),
        ({"modules": ["configuration"], "limits": {"max_minutes": 60}}, "validation_error"),
        ({"modules": []}, "validation_error"),
    ])
    def test_invalid_runs(self, project, body, code):
        api, token, pid = project
        _problem(api.post(f"/projects/{pid}/runs", body, token=token), 422, code)

    def test_risky_modules_need_confirmation(self, project, monkeypatch):
        api, token, pid = project
        monkeypatch.setitem(MODULES, "authentication", Probe(risky=True))
        _problem(_run(api, token, pid, modules=("authentication",)), 422, "risk_confirmation_required")
        r = api.post(f"/projects/{pid}/runs", {"modules": ["authentication"], "confirm_risk": True}, token=token)
        assert r.status_code == 201 and r.get_json()["config"]["confirmed_risk"] is True

    def test_cancel_a_queued_run(self, project):
        api, token, pid = project
        _run(api, token, pid)
        r = api.post(f"/projects/{pid}/runs/1/cancel", token=token).get_json()
        assert (r["status"], r["end_reason"]) == ("cancelled", "cancelled_by_user")
        _problem(api.post(f"/projects/{pid}/runs/1/cancel", token=token), 409, "run_finished")
        assert _run(api, token, pid).status_code == 201  # ya no hay una activa

    def test_foreign_project(self, project, make_account):
        api, token, pid = project
        _run(api, token, pid)
        other = api.token(make_account())
        _problem(api.get(f"/projects/{pid}/runs/1", token=other), 404)
        _problem(api.post(f"/projects/{pid}/runs/1/cancel", token=other), 404)


# --- Ejecutar --------------------------------------------------------------------------------

class TestExecution:
    @pytest.fixture(autouse=True)
    def _probe_registered(self, monkeypatch):
        # La API solo encola módulos registrados: el falso se registra durante la prueba.
        monkeypatch.setitem(MODULES, "authentication", Probe())

    def test_configuration_module_end_to_end(self, project, worker_conn, settings, owner_engine):
        api, token, pid = project
        _run(api, token, pid)
        ctx, _ = _execute(worker_conn, settings, MODULES)
        assert _status(api, token, pid) == ("completed", "normal")
        detected = {d["finding_type"] for d in ctx.detections}
        assert {"configuration.missing_header.csp", "configuration.server_banner"} <= detected
        with owner_engine.connect() as c:
            rows = {r.variant: r for r in c.execute(
                text("SELECT variant, verdict, observed FROM platform.results WHERE project_id = :p"), {"p": pid})}
        # Las cuatro comprobaciones quedan como filas distintas (antes la clave única descartaba tres).
        assert set(rows) == {"headers", "cors", "errors", "tls"}
        assert rows["headers"].verdict == "fail" and "csp" in rows["headers"].observed
        assert rows["tls"].verdict == "fail" and rows["cors"].verdict == "pass"
        body = api.get(f"/projects/{pid}/runs/1", token=token).get_json()
        # headers, cors y dos sondas de errores
        assert body["progress"]["percent"] == 100 and body["progress"]["requests_sent"] == 4

    def test_rate_limit_is_enforced(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",), rps=2)
        ctx, clock = _execute(worker_conn, settings, {"authentication": Probe(requests=5)})
        # 6 peticiones (login + 5) a 2 por segundo: al menos 2,5 s de espera.
        assert ctx.requests_sent == 6 and clock.slept == pytest.approx(2.5, abs=0.01)

    def test_request_budget_stops_the_run(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",), max_requests=3)
        ctx, _ = _execute(worker_conn, settings, {"authentication": Probe(requests=10)})
        assert ctx.requests_sent == 3 and _status(api, token, pid) == ("completed", "limit_reached")

    def test_duration_limit_stops_the_run(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",), max_minutes=1)
        clock = FakeClock()
        _execute(worker_conn, settings, {"authentication": Probe(on_cell=lambda ctx, cell: setattr(clock, "now", clock.now + 120))},
                 clock)
        assert _status(api, token, pid) == ("completed", "limit_reached")

    def test_cancel_while_running(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",))

        def cancel(ctx, cell):
            assert api.post(f"/projects/{pid}/runs/1/cancel", token=token).get_json()["cancel_requested"]
        # La cancelación se consulta cada 0,5 s: con 10 peticiones a 5 por segundo (2 s) se detecta.
        ctx, _ = _execute(worker_conn, settings, {"authentication": Probe(requests=10, on_cell=cancel)})
        assert _status(api, token, pid) == ("cancelled", "cancelled_by_user")
        assert ctx.requests_sent < 11   # se detuvo antes de terminar la celda

    def test_token_is_renewed_on_401(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",))

        def revoke(ctx, cell):
            ctx.request("GET", "/me", cell.identity)
            Fake.valid_token = "otro"        # la API invalida el token a mitad de la ejecución
        ctx, _ = _execute(worker_conn, settings, {"authentication": Probe(on_cell=revoke)})
        assert Fake.issued == 2              # re-login
        assert _status(api, token, pid) == ("completed", "normal")

    def test_permission_401_does_not_expire_the_identity(self, project, worker_conn, settings, owner_engine):
        """VAmPI responde 401 cuando falta permiso (no solo con el token vencido): un re-login, no más,
        y la identidad sigue activa porque su login funciona."""
        api, token, pid = project
        _run(api, token, pid, modules=("authentication",))

        def denied(ctx, cell):
            for _ in range(5):
                assert ctx.request("GET", "/admin-only", cell.identity).status in (401, 404)
        Fake.deny_path = "/admin-only"
        _execute(worker_conn, settings, {"authentication": Probe(on_cell=denied)})
        assert Fake.issued == 2          # el login inicial y un único re-login
        with owner_engine.connect() as c:
            status = c.execute(text("SELECT status FROM platform.identities WHERE project_id = :p AND auth_type = 'login'"),
                               {"p": pid}).scalar_one()
        assert status == "active"
        assert _status(api, token, pid) == ("completed", "normal")

    def test_rate_limited_login_skips_but_does_not_expire(self, project, worker_conn, settings, owner_engine):
        """Un 429 en el login (la API frena, quizá por nuestras propias pruebas) no vence la credencial."""
        api, token, pid = project
        Fake.login_fail, Fake.login_status = True, 429
        _run(api, token, pid, modules=("authentication",))
        _execute(worker_conn, settings, {"authentication": Probe()})
        with owner_engine.connect() as c:
            verdict = c.execute(text("SELECT verdict FROM platform.results WHERE project_id = :p"), {"p": pid}).scalar_one()
            status = c.execute(text("SELECT status FROM platform.identities WHERE project_id = :p AND auth_type = 'login'"),
                               {"p": pid}).scalar_one()
        assert (verdict, status) == ("skipped", "active")

    def test_failed_login_expires_the_identity_and_skips_its_cells(self, project, worker_conn, settings, owner_engine):
        api, token, pid = project
        Fake.login_fail = True
        _run(api, token, pid, modules=("authentication",))
        _execute(worker_conn, settings, {"authentication": Probe()})
        with owner_engine.connect() as c:
            verdict = c.execute(text("SELECT verdict FROM platform.results WHERE project_id = :p"), {"p": pid}).scalar_one()
            status = c.execute(text("SELECT status FROM platform.identities WHERE project_id = :p AND auth_type = 'login'"),
                               {"p": pid}).scalar_one()
        assert (verdict, status) == ("skipped", "expired_credential")

    @pytest.mark.parametrize("fail, expected", [(False, "deleted"), (True, "failed")])
    def test_created_resources_are_cleaned_up(self, project, worker_conn, settings, owner_engine, fail, expected):
        api, token, pid = project
        Fake.delete_fail = fail
        _run(api, token, pid, modules=("authentication",))
        _execute(worker_conn, settings, {"authentication": Probe(create=True)})
        with owner_engine.connect() as c:
            row = c.execute(text("SELECT status, attempts FROM platform.created_resources WHERE project_id = :p"),
                            {"p": pid}).one()
        assert row.status == expected and Fake.deletes.count("/items/7") == (3 if fail else 1)

    def test_lost_verification_cancels_the_run(self, project, worker_conn, settings, owner_engine):
        api, token, pid = project
        _run(api, token, pid)
        lab_off = EngineSettings(**{**settings.__dict__, "lab_mode": False, "lab_targets": ()})
        _execute(worker_conn, lab_off, MODULES)
        assert _status(api, token, pid) == ("cancelled", "verification_invalid")
        assert api.get(f"/projects/{pid}", token=token).get_json()["verification"]["status"] == "pending"
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM platform.security_events WHERE event_type = 'verification_lost' "
                                  "AND project_id = :p"), {"p": pid}).scalar_one() == 1

    def test_repeat_copies_the_configuration(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid, rps=3)
        _execute(worker_conn, settings, MODULES)
        r = api.post(f"/projects/{pid}/runs/1/repeat", token=token).get_json()
        assert (r["number"], r["repeat_of"], r["config"]["limits"]["rps"]) == (2, 1, 3)

    def test_progress_stream(self, project, worker_conn, settings):
        api, token, pid = project
        _run(api, token, pid)
        _execute(worker_conn, settings, MODULES)
        r = api.get(f"/projects/{pid}/runs/1/events", token=token)
        body = r.get_data(as_text=True)
        assert r.mimetype == "text/event-stream" and "event: progress" in body and "event: end" in body



class TestStreamLimits:
    """Cada SSE ocupa un hilo durante minutos: hay un tope por usuario y en total (estrés de la fase 12)."""

    def test_limit_per_user_and_release(self, project, worker_conn, settings):
        from app.routes import runs as runs_route
        api, token, pid = project
        _run(api, token, pid)
        _execute(worker_conn, settings, MODULES)
        me = api.get("/me", token=token).get_json()["id"]
        import uuid as _uuid
        with runs_route._streams_lock:
            runs_route._streams["by_user"][_uuid.UUID(me)] = runs_route.SSE_MAX_STREAMS_PER_USER
            runs_route._streams["total"] += runs_route.SSE_MAX_STREAMS_PER_USER
        try:
            r = api.get(f"/projects/{pid}/runs/1/events", token=token)
            assert r.status_code == 429 and r.get_json()["code"] == "too_many_streams" and r.headers["Retry-After"]
        finally:
            with runs_route._streams_lock:
                runs_route._streams["by_user"].pop(_uuid.UUID(me), None)
                runs_route._streams["total"] -= runs_route.SSE_MAX_STREAMS_PER_USER
        before = runs_route._streams["total"]
        body = api.get(f"/projects/{pid}/runs/1/events", token=token).get_data(as_text=True)
        assert "event: end" in body and runs_route._streams["total"] == before     # el cupo se devuelve

# --- Worker ------------------------------------------------------------------------------------

class TestWorker:
    def test_only_one_worker_claims_a_run(self, project, settings):
        api, token, pid = project
        _run(api, token, pid)
        conns = [psycopg.connect(host=settings.db_host, port=settings.db_port, dbname=settings.db_name,
                                 user=settings.db_user, password=settings.db_password) for _ in range(2)]
        try:
            claims = [Worker(lambda c=c: c, name=f"w{i}").claim() for i, c in enumerate(conns)]
        finally:
            for c in conns:
                c.close()
        assert sum(x is not None for x in claims) == 1

    def test_reconcile_orphans(self, project, worker_conn, owner_engine):
        api, token, pid = project
        with owner_engine.begin() as c:
            user = c.execute(text("SELECT owner_id FROM platform.projects WHERE id = :p"), {"p": pid}).scalar_one()
            c.execute(text("INSERT INTO platform.runs (project_id, created_by, config, created_at) "
                           "VALUES (:p, :u, '{}', now() - interval '20 minutes')"), {"p": pid, "u": user})
        lost, stale = Worker(lambda: worker_conn).reconcile()
        assert stale >= 1 and _status(api, token, pid) == ("failed", "lost_in_queue")
        with owner_engine.begin() as c:
            c.execute(text("INSERT INTO platform.runs (project_id, created_by, config, status, started_at, claimed_by, "
                           "heartbeat_at) VALUES (:p, :u, '{}', 'running', now(), 'muerto', now() - interval '5 minutes')"),
                      {"p": pid, "u": user})
        lost, _ = Worker(lambda: worker_conn).reconcile()
        assert lost >= 1 and _status(api, token, pid, 2) == ("failed", "worker_lost")
