"""Estrés y escenarios inesperados de lo integrado hoy (fases 7 a 12).

APIs hostiles o rotas contra los módulos, el proxy de salida bajo carga y con
clientes maliciosos, el motor de hallazgos con miles de detecciones y los
reportes y el paquete con entradas extremas. Cada prueba documenta el
escenario y lo que debe pasar: nunca un fallo de toda la ejecución, nunca un
contador o un hilo que se quede tomado, nunca un falso positivo por una
respuesta genérica.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
import uuid

import pytest

from app import protection, reports
from app.engine.modules import MODULES
from app.engine.runner import CellResult
from app.security import egress_proxy as ep
from app.security.safe_http import Response

from .test_modules import FakeApi, make_ctx

OWN_MODULES = ["authentication", "configuration", "object_access", "function_access", "properties",
               "resource_consumption", "sql_injection"]


def run_all(api) -> dict[str, list[CellResult | Exception]]:
    """Como el Runner: cada celda se evalúa por separado; se anota cualquier excepción que se escape."""
    out = {}
    for name in OWN_MODULES:
        ctx = make_ctx(api)
        module = MODULES[name]
        results = []
        if module.requirements(ctx) is None:
            for cell in module.plan(ctx):
                try:
                    results.append(module.evaluate(ctx, cell))
                except Exception as exc:  # noqa: BLE001 - es justo lo que se quiere detectar
                    results.append(exc)
        out[name] = results
    return out


def escaped(results) -> list[str]:
    return [f"{m}: {type(r).__name__}: {str(r)[:80]}" for m, rs in results.items() for r in rs
            if isinstance(r, Exception) and type(r).__name__ not in ("FetchError", "BlockedDestination",
                                                                     "IdentityExpired")]


def hostile(body: bytes, status=200, headers=None):
    """Una API que responde lo mismo a todo menos al login (para que las identidades entren)."""
    base = FakeApi(secure=False)

    def api(method, url, h, b):
        if url.endswith("/login") and method == "POST":
            return base(method, url, h, b)
        return Response(status, {"content-type": "application/json", **(headers or {})}, body, url)
    return api


# --- Módulos contra APIs hostiles --------------------------------------------------------------

@pytest.mark.parametrize("name, body", [
    ("JSON anidado 100 000 niveles", b"[" * 100_000 + b"]" * 100_000),
    ("bytes que no son UTF-8", bytes(range(256)) * 64),
    ("JSON con tipos inesperados", json.dumps({"users": [1, None, "x", [], {"admin": {"role": True}}],
                                               "Books": "no-es-lista", "data": [[[[{}]]]]}).encode()),
    ("lista enorme", json.dumps([{"id": i, "secret": "x"} for i in range(30_000)]).encode()),
    ("vacío", b""),
    ("HTML de una SPA", b"<!doctype html><html><body><div id=app></div></body></html>"),
])
def test_hostile_bodies_never_escape_a_cell(name, body):
    assert escaped(run_all(hostile(body))) == [], name


def test_hostile_headers_never_escape_a_cell():
    weird = {"server": "x" * 10_000, "location": "//evil.example/" + "a" * 5000,
             "access-control-allow-origin": "\x00\x01", "set-cookie": "a=" + "b" * 4000}
    assert escaped(run_all(hostile(b'{"ok": true}', status=201, headers=weird))) == []


def test_login_with_unexpected_token_types():
    """Un login que devuelve el token como número, lista o un JWT roto no rompe nada."""
    for payload in ({"auth_token": 123}, {"auth_token": ["a"]}, {"auth_token": "a.b.c"}, {"auth_token": "eyJ" * 5000}):
        base = FakeApi(secure=False)

        def api(method, url, h, b, payload=payload):
            if url.endswith("/login") and method == "POST":
                return Response(200, {"content-type": "application/json"}, json.dumps(payload).encode(), url)
            return base(method, url, h, b)
        assert escaped(run_all(api)) == [], payload


def test_catch_all_api_does_not_produce_access_control_false_positives():
    """Una API (o un proxy delante) que responde 200 con la misma página a CUALQUIER ruta: no es BOLA,
    ni BFLA, ni una operación sin autenticación. Sin cuidado, eso son hallazgos críticos falsos."""
    results = run_all(hostile(b'{"message": "ok"}'))
    detections = {d["finding_type"] for rs in results.values() for r in rs if isinstance(r, CellResult)
                  for d in r.detections}
    assert not detections & {"object_access.foreign_resource_read", "function_access.admin_operation_allowed",
                             "authentication.no_auth_required", "authentication.invalid_token_accepted"}, detections


# --- Proxy de salida bajo carga y con clientes maliciosos --------------------------------------

@pytest.fixture
def lab_proxy():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Slow(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            time.sleep(0.05)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    authority = f"127.0.0.1:{upstream.server_address[1]}"
    grants = ep.Grants(lab_mode=True, lab_targets=(authority,))
    proxy = ep.ProxyServer(("127.0.0.1", 0), grants)
    for s in (upstream, proxy):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield grants, proxy.server_address[1], authority
    for s in (upstream, proxy):
        s.shutdown()
        s.server_close()


def _get(port, authority, token, timeout=20):
    auth = base64.b64encode(f"kotaro:{token}".encode()).decode()
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(f"GET http://{authority}/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
        data = b""
        while chunk := s.recv(4096):
            data += chunk
    return int(data[9:12]) if data[:4] == b"HTTP" else 0


def test_proxy_under_100_concurrent_connections(lab_proxy):
    grants, port, authority = lab_proxy
    g = grants.create(f"http://{authority}", seconds=120, rps=50, max_connections=1000)
    statuses = []
    threads = [threading.Thread(target=lambda: statuses.append(_get(port, authority, g.token))) for _ in range(100)]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert len(statuses) == 100 and set(statuses) <= {200, 429}
    assert statuses.count(200) >= 90                         # la cola absorbe la ráfaga
    assert g.active == 0                                     # ningún contador queda tomado
    assert g.connections == statuses.count(200)
    assert time.monotonic() - started < 30


def test_proxy_slowloris_does_not_hold_a_thread_forever(lab_proxy):
    """Un cliente que manda las cabeceras de a un byte: el proxy corta por tiempo total, no por byte."""
    _, port, _ = lab_proxy
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    started = time.monotonic()
    try:
        for ch in b"GET http://x/ HTTP/1.1\r\nHost: x\r\nX-Slow: " + b"a" * 400:
            s.sendall(bytes([ch]))
            time.sleep(0.05)
            if time.monotonic() - started > 15:
                break
        s.settimeout(15)
        closed = s.recv(100)
    except OSError:
        closed = b""
    finally:
        s.close()
    elapsed = time.monotonic() - started
    assert elapsed < ep.HEADER_SECONDS + 5 and (closed == b"" or closed.startswith(b"HTTP/1.1 4"))


@pytest.mark.parametrize("raw", [b"\r\n\r\n", b"GARBAGE\r\n\r\n", b"GET\r\n\r\n", "GET ñ HTTP/1.1\r\n\r\n".encode(),
                                 b"CONNECT nohost HTTP/1.1\r\n\r\n", b"GET http://x/ HTTP/1.1\r\nSinDosPuntos\r\n\r\n",
                                 b"GET http://x/ HTTP/1.1\r\n" + b"X: " + b"a" * 20_000 + b"\r\n\r\n"])
def test_proxy_garbage_requests_get_an_answer_and_no_crash(lab_proxy, raw):
    grants, port, authority = lab_proxy
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(raw)
        try:
            data = s.recv(200)
        except OSError:
            data = b""
    assert data == b"" or data.startswith(b"HTTP/1.1 4")
    g = grants.create(f"http://{authority}", seconds=60, rps=50, max_connections=10)
    assert _get(port, authority, g.token) == 200          # sigue atendiendo


def test_proxy_unreachable_upstream_releases_the_slot(lab_proxy):
    grants, port, _ = lab_proxy
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = f"127.0.0.1:{closed.getsockname()[1]}"
    closed.close()
    grants.lab_targets = (*grants.lab_targets, dead)
    g = grants.create(f"http://{dead}", seconds=60, rps=50, max_connections=50)
    assert {_get(port, dead, g.token) for _ in range(5)} == {502}
    assert g.active == 0


# --- Motor de hallazgos, reportes y paquete con entradas extremas -------------------------------

def test_evidence_trim_handles_huge_and_odd_values():
    from app.engine.findings import _trim_evidence
    huge = {"response": {"body": "x" * 2_000_000}, "request": {"path": "/x"}, "raw": b"\x00\xff", "n": float("inf")}
    out = _trim_evidence(huge)
    assert len(json.dumps(out, default=str)) <= 10 * 1024


def test_report_html_and_xlsx_with_thousands_of_findings():
    findings = [{"id": str(uuid.uuid4()), "module": "zap", "finding_type": "zap.alert", "rule": f"zap:{i}",
                 "severity": "low", "title": f"=HYPERLINK(\"http://x\") {i} <img src=x onerror=alert(1)>",
                 "status": "new", "accepted": None, "operation": "GET /x", "identity": "Anónima", "owasp": "API8:2023",
                 "cwe": None, "category": "ZAP", "recommendation": "r" * 500, "gateway_mitigation": None,
                 "new_in_this_run": True, "evidence": {"body": "\x00" * 100}} for i in range(3000)]
    report = {"generated_at": "2026-11-29T00:00:00+00:00",
              "project": {"id": "p", "name": "<b>x</b>", "base_url": "https://x", "is_lab": False},
              "run": {"number": 1, "status": "completed", "end_reason": "normal", "modules": ["zap"], "limits": {},
                      "started_at": None, "finished_at": None, "requests_sent": 1},
              "summary": {"detected": 3000, "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 3000, "info": 0},
                          "new": 3000, "resolved_in_this_run": 0, "gateway_mitigable": 0, "code_fixes": 3000,
                          "coverage": {"pass": 0, "fail": 1, "skipped": 0, "error": 0}},
              "findings": findings, "resolved": []}
    started = time.monotonic()
    html = reports.render_html(report)
    xlsx = reports.render_xlsx(report)
    assert time.monotonic() - started < 10
    assert "<img src=x" not in html and "<b>x</b>" not in html
    import io
    import zipfile
    sheet = zipfile.ZipFile(io.BytesIO(xlsx)).read("xl/worksheets/sheet2.xml").decode()
    assert "<f>" not in sheet and "\x00" not in sheet


@pytest.mark.parametrize("name", ["", "ñandú 🚀 ‮", "x" * 5000, "a;b{c}$d\n\"e'"])
def test_protection_package_with_odd_project_names(name):
    p = protection.build(protection.PackageInput(name, "https://api.example.com", 1, [
        {"id": "1", "module": "configuration", "finding_type": "configuration.x", "severity": "low", "title": name,
         "mitigation": "security_headers"}]))
    import io
    import zipfile
    conf = zipfile.ZipFile(io.BytesIO(p.data)).read("nginx.conf").decode()
    first_lines = conf.splitlines()[:4]
    assert all(line.startswith("#") for line in first_lines) and conf.count("server {") == 1


# --- Contratos hostiles por la API -------------------------------------------------------------

@pytest.mark.parametrize("body, ctype", [
    (b'{"openapi": "3.0.0", "x": ' + b"[" * 100_000 + b"]" * 100_000 + b"}", "application/json"),
    (b"openapi: 3.0.0\nx: " + b"[" * 50_000 + b"]" * 50_000 + b"\n", "application/yaml"),
])
def test_endlessly_nested_contract_is_a_422_not_a_500(api, make_account, body, ctype):
    token = api.token(make_account())
    pid = api.post("/projects", {"name": "x", "base_url": "https://nested.example.com"}, token=token).get_json()["id"]
    r = api.request("POST", f"/projects/{pid}/contracts", data=body, content_type=ctype, token=token)
    assert r.status_code == 422, (r.status_code, r.get_json())
    assert r.get_json()["code"] == "invalid_contract"
