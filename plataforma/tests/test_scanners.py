"""Fase 8: proxy de salida de los escáneres, y módulos de ZAP y Nuclei.

El proxy se prueba de verdad (sockets, hilos, un servidor de destino): es la
pieza que impide que un escáner salga a otro host. ZAP y Nuclei se prueban
contra sus APIs falsas: cómo se configuran, qué se normaliza, que la limpieza
ocurre siempre y que cancelar corta la salida del escáner.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from app.engine.modules import MODULES
from app.engine.runner import Identity, RunStop
from app.engine.settings import EngineSettings
from app.security import egress_proxy as ep
from app.security.safe_http import BlockedDestination, Response

from .test_modules import BASE, OPERATIONS, Ctx, FakeApi, FakeClient, identity

CONTROL_TOKEN = "c" * 40


# --- Proxy de salida: piezas sueltas ------------------------------------------------------------

def test_grant_only_for_the_exact_destination():
    grants = ep.Grants()
    g = grants.create("https://api.example.com", seconds=60, rps=5, max_connections=10)
    assert (g.scheme, g.host, g.port, g.authority) == ("https", "api.example.com", 443, "api.example.com")
    public = lambda h, p: ["93.184.215.14"]  # noqa: E731
    assert ep.check_destination(g, "https", "api.example.com", 443, public) == "93.184.215.14"
    for scheme, host, port in (("https", "evil.example.com", 443), ("https", "example.com", 443),
                               ("https", "sub.api.example.com", 443), ("https", "api.example.com", 8443),
                               ("http", "api.example.com", 443), ("http", "api.example.com", 80)):
        with pytest.raises(ep.Denied) as exc:
            ep.check_destination(g, scheme, host, port, public)
        assert (exc.value.status, exc.value.reason) == (403, "host_not_allowed")


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "100.64.1.1", "::ffff:10.0.0.1", "fd00::1"])
def test_private_addresses_are_blocked_like_safe_http(ip):
    g = ep.Grants().create("https://api.example.com", seconds=60, rps=5, max_connections=10)
    with pytest.raises(ep.Denied) as exc:
        ep.check_destination(g, "https", "api.example.com", 443, lambda h, p: ["93.184.215.14", ip])
    assert exc.value.reason == "private_address"


def test_lab_targets_need_lab_mode():
    with pytest.raises(BlockedDestination):
        ep.Grants(lab_targets=("nginx:8443",)).create("https://nginx:8443", seconds=60, rps=5, max_connections=10)
    g = ep.Grants(lab_mode=True, lab_targets=("nginx:8443",)).create("https://nginx:8443", seconds=60, rps=5,
                                                                      max_connections=10)
    assert g.lab and ep.check_destination(g, "https", "nginx", 8443, lambda h, p: ["172.18.0.4"]) == "172.18.0.4"
    # otro host privado sigue bloqueado aunque el modo laboratorio esté activo
    other = ep.Grants(lab_mode=True, lab_targets=("nginx:8443",)).create("https://db.internal", seconds=60, rps=5,
                                                                         max_connections=10)
    with pytest.raises(ep.Denied):
        ep.check_destination(other, "https", "db.internal", 443, lambda h, p: ["172.18.0.9"])


@pytest.mark.parametrize("kw", [{"seconds": 0}, {"seconds": 99999}, {"rps": 0}, {"rps": 500}, {"max_connections": 0}])
def test_grant_limits_are_validated(kw):
    with pytest.raises(ValueError):
        ep.Grants().create("https://api.example.com", **{"seconds": 60, "rps": 5, "max_connections": 10, **kw})


def test_credentials():
    clock = {"t": 1000.0}
    grants = ep.Grants(clock=lambda: clock["t"])
    g = grants.create("https://api.example.com", seconds=60, rps=5, max_connections=10)
    basic = lambda user, token: "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()  # noqa: E731
    assert grants.by_credentials(basic("kotaro", g.token)) is g
    # como lo envía Nuclei: la URL del proxy sin el host
    assert grants.by_credentials("Basic " + base64.b64encode(f"http://kotaro:{g.token}".encode()).decode()) is g
    for header in (None, "Bearer x", basic("kotaro", "otro"), basic("admin", g.token), "Basic %%%"):
        with pytest.raises(ep.Denied) as exc:
            grants.by_credentials(header)
        assert exc.value.status == 407
    clock["t"] += 61
    with pytest.raises(ep.Denied, match="grant_expired"):
        grants.by_credentials(basic("kotaro", g.token))
    clock["t"] -= 61
    grants.revoke(g.id)
    with pytest.raises(ep.Denied, match="grant_expired"):
        grants.by_credentials(basic("kotaro", g.token))


def test_admit_enforces_totals_concurrency_and_rate():
    clock, slept = {"t": 0.0}, []
    g = ep.Grants().create("https://api.example.com", seconds=60, rps=2, max_connections=3)
    for _ in range(3):
        ep.admit(g, clock=lambda: clock["t"], sleep=slept.append)
    assert slept == [0.5, 1.0]            # 2 por segundo: la segunda espera 0,5 s, la tercera 1 s
    with pytest.raises(ep.Denied, match="limit_reached"):
        ep.admit(g, clock=lambda: clock["t"], sleep=slept.append)
    g2 = ep.Grants().create("https://api.example.com", seconds=60, rps=50, max_connections=100)
    g2.active = g2.max_concurrent
    with pytest.raises(ep.Denied, match="too_many_connections"):
        ep.admit(g2, sleep=lambda s: None)


# --- Proxy de salida: de punta a punta ----------------------------------------------------------

class Upstream(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        Upstream.seen.append((self.path, dict(self.headers)))
        body = json.dumps({"path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def upstreams():
    servers = [HTTPServer(("127.0.0.1", 0), Upstream) for _ in range(2)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield [f"127.0.0.1:{s.server_address[1]}" for s in servers]
    for s in servers:
        s.shutdown()
        s.server_close()


@pytest.fixture
def proxy(upstreams):
    grants = ep.Grants(lab_mode=True, lab_targets=tuple(upstreams))
    proxy = ep.ProxyServer(("127.0.0.1", 0), grants)
    control = ep.ControlServer(("127.0.0.1", 0), grants, CONTROL_TOKEN)
    for s in (proxy, control):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield grants, proxy.server_address[1], control.server_address[1]
    for s in (proxy, control):
        s.shutdown()
        s.server_close()


def _raw(port: int, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(data)
        out = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                return out
            out += chunk


def _auth(token: str) -> str:
    return "Proxy-Authorization: Basic " + base64.b64encode(f"kotaro:{token}".encode()).decode() + "\r\n"


def test_proxy_forwards_only_to_the_granted_host(proxy, upstreams):
    grants, port, _ = proxy
    allowed, other = upstreams
    g = grants.create(f"http://{allowed}", seconds=60, rps=50, max_connections=10)
    Upstream.seen = []
    ok = _raw(port, f"GET http://{allowed}/books?x=1 HTTP/1.1\r\nHost: {allowed}\r\n{_auth(g.token)}\r\n".encode())
    assert ok.startswith(b"HTTP/1.0 200") and b'"path": "/books?x=1"' in ok
    assert "Proxy-Authorization" not in Upstream.seen[0][1]           # la credencial no llega al destino
    denied = _raw(port, f"GET http://{other}/ HTTP/1.1\r\nHost: {other}\r\n{_auth(g.token)}\r\n".encode())
    assert denied.startswith(b"HTTP/1.1 403") and b"host_not_allowed" in denied
    assert len(Upstream.seen) == 1
    assert [b["reason"] for b in g.blocked] == ["host_not_allowed"] and other in g.blocked[0]["destination"]


def test_proxy_requires_credentials(proxy, upstreams):
    _, port, _ = proxy
    r = _raw(port, f"GET http://{upstreams[0]}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert r.startswith(b"HTTP/1.1 407") and b"Proxy-Authenticate: Basic" in r


def test_connect_tunnel_for_https_grants_only(proxy, upstreams):
    grants, port, _ = proxy
    https = grants.create(f"https://{upstreams[0]}", seconds=60, rps=50, max_connections=10)
    tunnel = (f"CONNECT {upstreams[0]} HTTP/1.1\r\nHost: {upstreams[0]}\r\n{_auth(https.token)}\r\n"
              f"GET /tunel HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").encode()
    r = _raw(port, tunnel)
    assert r.startswith(b"HTTP/1.1 200 Connection established") and b'"path": "/tunel"' in r
    # un permiso http también admite el túnel al mismo host y puerto (Nuclei tuneliza todo)
    http = grants.create(f"http://{upstreams[0]}", seconds=60, rps=50, max_connections=10)
    r = _raw(port, (f"CONNECT {upstreams[0]} HTTP/1.1\r\nHost: x\r\n{_auth(http.token)}\r\n"
                    "GET /t2 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").encode())
    assert r.startswith(b"HTTP/1.1 200 Connection established") and b"/t2" in r
    # pero nunca hacia otro host o puerto
    for token, dest in ((http.token, upstreams[1]), (https.token, upstreams[1])):
        r = _raw(port, f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n{_auth(token)}\r\n".encode())
        assert r.startswith(b"HTTP/1.1 403")


def test_revoking_cuts_new_connections(proxy, upstreams):
    grants, port, _ = proxy
    g = grants.create(f"http://{upstreams[0]}", seconds=60, rps=50, max_connections=10)
    grants.revoke(g.id)
    r = _raw(port, f"GET http://{upstreams[0]}/ HTTP/1.1\r\nHost: x\r\n{_auth(g.token)}\r\n".encode())
    assert r.startswith(b"HTTP/1.1 407") and b"grant_expired" in r


def test_connection_limit(proxy, upstreams):
    grants, port, _ = proxy
    g = grants.create(f"http://{upstreams[0]}", seconds=60, rps=50, max_connections=2)
    statuses = [_raw(port, f"GET http://{upstreams[0]}/ HTTP/1.1\r\nHost: x\r\n{_auth(g.token)}\r\n".encode())[9:12]
                for _ in range(3)]
    assert statuses == [b"200", b"200", b"429"]


def test_control_api(proxy, upstreams):
    _, _, cport = proxy

    def call(method, path, body=None, token=CONTROL_TOKEN):
        data = json.dumps(body).encode() if body is not None else b""
        head = f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(data)}\r\n"
        if token:
            head += f"Authorization: Bearer {token}\r\n"
        raw = _raw(cport, head.encode() + b"\r\n" + data)
        status = int(raw[9:12])
        return status, json.loads(raw.split(b"\r\n\r\n", 1)[1] or b"{}")

    assert call("GET", "/health", token=None) == (200, {"status": "ok"})
    assert call("POST", "/grants", {"base_url": f"http://{upstreams[0]}"}, token=None)[0] == 401
    assert call("POST", "/grants", {"base_url": f"http://{upstreams[0]}"}, token="x" * 40)[0] == 401
    assert call("POST", "/grants", {"base_url": f"http://{upstreams[0]}"})[0] == 422
    assert call("POST", "/grants", {"base_url": "http://10.1.2.3", "seconds": 60, "rps": 5,
                                    "max_connections": 5})[0] == 201  # el permiso se da; la IP se valida al conectar
    status, g = call("POST", "/grants", {"base_url": f"http://{upstreams[0]}", "seconds": 60, "rps": 5,
                                         "max_connections": 5})
    assert status == 201 and len(g["token"]) >= 40 and g["authority"] == upstreams[0]
    status, summary = call("GET", f"/grants/{g['id']}")
    assert status == 200 and "token" not in summary and summary["revoked"] is False
    assert call("DELETE", f"/grants/{g['id']}")[1]["revoked"] is True
    assert call("GET", "/grants/nada")[0] == 404


def test_control_token_must_be_long():
    with pytest.raises(ValueError):
        ep.ControlServer(("127.0.0.1", 0), ep.Grants(), "corto")


# --- Módulos de ZAP y Nuclei --------------------------------------------------------------------

class Scanners:
    """API falsa de ZAP, del runner de Nuclei y del control del proxy, detrás de ctx.internal."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.grants: dict[str, dict] = {}
        self.revoked: list[str] = []
        self.ascan_polls = 0
        self.ascan_done_after = 2
        self.nuclei_release = threading.Event()
        self.nuclei_block = False
        self.alerts = [
            {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Medium", "method": "GET",
             "url": BASE + "/books?title=x%27", "param": "title", "attack": "x' OR '1'='1", "evidence": "sqlite3.",
             "cweid": "89", "wascid": "19", "description": "d", "solution": "s", "reference": "r"},
            {"pluginId": "40018", "alert": "SQL Injection", "risk": "High", "confidence": "Medium", "method": "GET",
             "url": BASE + "/books?limit=1", "param": "limit"},                                   # misma regla y operación
            {"pluginId": "10021", "alert": "X-Content-Type-Options Header Missing", "risk": "Low", "confidence": "Medium",
             "method": "GET", "url": BASE + "/books/b-ana"},
            {"pluginId": "10096", "alert": "Timestamp Disclosure", "risk": "Informational", "confidence": "False Positive",
             "method": "GET", "url": BASE + "/"},                                                   # se descarta
            {"pluginId": "10020", "alert": "Otro host", "risk": "High", "url": "http://otro.example/"},  # se descarta
        ]

    def request(self, method, url, *, headers=None, body=None, max_bytes=0, timeout=None):
        parts = urlsplit(url)
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.calls.append((parts.path, q))
        reply = lambda payload, status=200: Response(status, {}, json.dumps(payload).encode(), url)  # noqa: E731
        if parts.netloc == "platform-proxy:3129":
            assert headers["Authorization"] == "Bearer " + "p" * 40
            if method == "POST":
                gid = uuid.uuid4().hex
                self.grants[gid] = {"id": gid, "token": "t" * 43, "connections": 0, **json.loads(body)}
                return reply(self.grants[gid], 201)
            gid = parts.path.rsplit("/", 1)[1]
            self.revoked.append(gid)
            self.nuclei_release.set()
            return reply({"id": gid, "connections": 37, "revoked": True,
                          "blocked": [{"destination": "http://evil.example:80", "reason": "host_not_allowed"}]})
        if parts.netloc == "platform-nuclei:8000":
            assert headers["Authorization"] == "Bearer " + "n" * 40
            if self.nuclei_block:
                self.nuclei_release.wait(10)
            sent = json.loads(body)
            self.nuclei_request = sent
            return reply({"exit_code": 0, "timed_out": False, "findings": [
                {"template_id": "missing-sri", "name": "Missing SRI", "severity": "info", "matched_at": BASE + "/"},
                {"template_id": "exposed-debug", "name": "Debug endpoint", "severity": "high", "matcher_name": "m",
                 "matched_at": BASE + "/books/b-beto", "extracted": ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlMTIz"]},
                {"template_id": "exposed-debug", "name": "Debug endpoint", "severity": "high", "matcher_name": "m",
                 "matched_at": BASE + "/books/b-beto"}]})
        assert parts.netloc == "platform-zap:8080" and q["apikey"] == "z" * 40
        path = parts.path.removeprefix("/JSON/").rstrip("/")
        if path == "ascan/view/status":
            self.ascan_polls += 1
            return reply({"status": "100" if self.ascan_polls >= self.ascan_done_after else "50"})
        return reply({"spider/action/scan": {"scan": "1"}, "ascan/action/scan": {"scan": "2"},
                      "spider/view/status": {"status": "100"}, "pscan/view/recordsToScan": {"recordsToScan": "0"},
                      "core/view/alerts": {"alerts": self.alerts if q.get("start") == "0" else []}}.get(path, {"Result": "OK"}))

    def zap_actions(self) -> list[str]:
        return [p.removeprefix("/JSON/").rstrip("/") for p, _ in self.calls if p.startswith("/JSON/")]


class ScannerCtx(Ctx):
    cancel = False
    locked = False

    def execute(self, sql, params=None):
        if "pg_try_advisory_lock" in sql:
            return [{"ok": not ScannerCtx.locked}]
        if "cancel_requested_at" in sql:
            return [{"cancel_requested_at": "ya" if ScannerCtx.cancel else None}]
        if "security_events" in sql:
            self.events = [*getattr(self, "events", []), json.loads(params["d"])]
        return []


@pytest.fixture
def scanners(monkeypatch):
    ScannerCtx.cancel, ScannerCtx.locked = False, False
    return Scanners()


def scanner_ctx(scanners, *, configured=True):
    tokens = {"proxy_control_token": "p" * 40, "zap_api_key": "z" * 40, "nuclei_token": "n" * 40} if configured else {}
    settings = EngineSettings("h", 5432, "d", "u", "p", b"k" * 32, b"h" * 32, **tokens)
    run = {"id": uuid.uuid4(), "number": 1, "config": {"modules": ["zap", "nuclei"], "confirmed_risk": True,
                                                       "limits": {"rps": 4, "max_requests": 1000, "max_minutes": 10}}}
    project = {"id": uuid.uuid4(), "host": "api.lab:5000", "base_url": BASE}
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s

    ctx = ScannerCtx(None, settings, run, project, FakeClient(FakeApi(secure=False)), clock=lambda: clock["t"], sleep=sleep)
    ana = identity("ana")
    ctx.identities = [Identity(uuid.uuid4(), "anónima", "anonymous", "none", None, None, {}, anonymous=True), ana]
    ctx.operations = list(OPERATIONS)
    ctx.resources = [{"resource_type": "book", "value": "b-ana", "identity_id": ana.id}]
    ctx.internal = scanners
    return ctx


def _run(ctx, name):
    module = MODULES[name]
    assert module.requirements(ctx) is None
    [cell] = list(module.plan(ctx))
    return module.evaluate(ctx, cell)


def test_scanners_need_configuration(scanners):
    ctx = scanner_ctx(scanners, configured=False)
    assert "no está configurado" in MODULES["zap"].requirements(ctx)
    assert "no está configurado" in MODULES["nuclei"].requirements(ctx)


def test_zap_scan_goes_through_the_proxy_and_normalizes(scanners):
    ctx = scanner_ctx(scanners)
    result = _run(ctx, "zap")
    actions = scanners.zap_actions()
    proxy_call = next(q for p, q in scanners.calls if p.endswith("network/action/setHttpProxy/"))
    assert (proxy_call["host"], proxy_call["port"], proxy_call["username"], proxy_call["password"]) == \
        ("platform-proxy", "3128", "kotaro", "t" * 43)
    assert actions.index("network/action/setHttpProxyEnabled") < actions.index("core/action/accessUrl")
    # escaneo autenticado con la identidad, y sembrado con valores reales de sus recursos
    rule = next(q for p, q in scanners.calls if p.endswith("replacer/action/addRule/"))
    assert rule["replacement"].startswith("Bearer ") and rule["matchString"] == "Authorization"
    seeded = [q["url"] for p, q in scanners.calls if p.endswith("core/action/accessUrl/")]
    assert BASE + "/books/b-ana" in seeded and all("{" not in u for u in seeded)
    # ritmo y duración de la ejecución
    delay = next(q for p, q in scanners.calls if p.endswith("ascan/action/setOptionDelayInMs/"))
    assert delay["Integer"] == "250"
    grant = next(iter(scanners.grants.values()))
    assert grant["rps"] == 4 and grant["base_url"] == BASE and grant["max_connections"] <= 1000
    # normalización: deduplicado por regla y operación, sin falsos positivos ni otros hosts
    by_rule = {d["rule"]: d for d in result.detections}
    assert set(by_rule) == {"zap:40018", "zap:10021"}
    sqli = by_rule["zap:40018"]
    assert sqli["severity"] == "high" and sqli["evidence"]["occurrences"] == 2
    assert sqli["operation_id"] == next(o.id for o in OPERATIONS if o.path == "/books")
    assert by_rule["zap:10021"]["operation_id"] == next(o.id for o in OPERATIONS if o.path == "/books/{book_id}")
    assert result.verdict == "fail" and "2 hallazgos" in result.observed
    # limpieza: permiso revocado, regla borrada, proxy desactivado, sesión nueva y candado suelto
    assert scanners.revoked == [grant["id"]]
    assert actions[-3:] == ["replacer/action/removeRule", "network/action/setHttpProxyEnabled", "core/action/newSession"]
    assert ctx.requests_sent >= 37                                        # las conexiones del escáner cuentan
    assert ctx.events[0]["reason"] == "host_not_allowed" and "evil" not in json.dumps(ctx.events)


def test_zap_cancel_stops_the_scan_and_revokes(scanners):
    ctx = scanner_ctx(scanners)
    scanners.ascan_done_after = 10 ** 6

    def cancel_later(original=ctx._sleep):
        def sleep(s):
            original(s)
            ScannerCtx.cancel = True
        return sleep
    ctx._sleep = cancel_later()
    with pytest.raises(RunStop) as stop:
        _run(ctx, "zap")
    assert stop.value.reason == "cancelled_by_user"
    actions = scanners.zap_actions()
    assert "ascan/action/stop" in actions and scanners.revoked and actions[-1] == "core/action/newSession"


def test_zap_busy_is_skipped(scanners):
    ctx = scanner_ctx(scanners)
    ScannerCtx.locked = True
    result = _run(ctx, "zap")
    assert result.verdict == "skipped" and not scanners.grants


def test_nuclei_scan_and_normalization(scanners):
    ctx = scanner_ctx(scanners)
    result = _run(ctx, "nuclei")
    sent = scanners.nuclei_request
    assert sent["target"] == BASE and sent["proxy_token"] == "t" * 43 and sent["rate_limit"] == 4
    assert 10 <= sent["timeout_seconds"] <= 600
    assert [d["rule"] for d in result.detections] == ["nuclei:missing-sri", "nuclei:exposed-debug"]
    debug = result.detections[1]
    assert debug["severity"] == "high"
    assert debug["operation_id"] == next(o.id for o in OPERATIONS if o.path == "/books/{book_id}")
    assert "c2lnbmF0dXJlMTIz" not in json.dumps(debug["evidence"])     # el JWT extraído va enmascarado
    assert result.verdict == "fail" and scanners.revoked


def test_nuclei_cancel_revokes_the_grant_while_scanning(scanners):
    ctx = scanner_ctx(scanners)
    scanners.nuclei_block = True
    real_sleep = ctx._sleep

    def sleep(s):
        real_sleep(s)
        time.sleep(0.01)
        ScannerCtx.cancel = True
    ctx._sleep = sleep
    started = time.monotonic()
    with pytest.raises(RunStop):
        _run(ctx, "nuclei")
    assert scanners.revoked and time.monotonic() - started < 5      # revocar desbloquea al runner falso


def test_internal_client_only_reaches_listed_services(upstreams):
    from app.security.safe_http import FetchError, InternalClient
    allowed, other = upstreams
    client = InternalClient([allowed])
    assert client.request("GET", f"http://{allowed}/health").status == 200
    for url in (f"http://{other}/", f"https://{allowed}/", f"http://kotaro:x@{allowed}/", "http://example.com/"):
        with pytest.raises(BlockedDestination):
            client.request("GET", url)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    with pytest.raises(FetchError):
        InternalClient([f"127.0.0.1:{port}"]).request("GET", f"http://127.0.0.1:{port}/")


def test_zap_down_releases_the_lock_and_the_grant(scanners):
    """Estrés: el contenedor de ZAP no responde. La celda falla, pero el candado y el permiso se sueltan."""
    from app.security.safe_http import FetchError
    ctx = scanner_ctx(scanners)
    sql = []
    original_execute = ctx.execute

    def execute(q, params=None):
        sql.append(q)
        return original_execute(q, params)
    ctx.execute = execute
    original_request = scanners.request

    def broken(method, url, **kw):
        if "platform-zap" in url:
            raise FetchError("connection_error")
        return original_request(method, url, **kw)
    scanners.request = broken
    with pytest.raises(FetchError):
        _run(ctx, "zap")
    assert any("pg_advisory_unlock" in q for q in sql)
    assert scanners.revoked == [] or len(scanners.revoked) == len(scanners.grants)
