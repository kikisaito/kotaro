"""Guardia SSRF (app/security/safe_http.py, ADR-016).

Criterio de aceptación de la fase 3: destinos privados, de metadatos y
redirecciones fuera del host bloqueados al 100 %.
"""

from __future__ import annotations

import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from app.security import safe_http
from app.security.safe_http import BlockedDestination, FetchError, SafeClient, Target, authority_of, ip_is_blocked


# --- Rangos prohibidos ------------------------------------------------------------

@pytest.mark.parametrize("ip", [
    "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "127.8.8.8", "0.0.0.0",
    "169.254.169.254",          # metadatos de AWS, GCP, Azure
    "169.254.170.2",            # credenciales de ECS
    "100.64.0.1",               # CGNAT
    "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.0.170",
    "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254",
    "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",   # IPv4 mapeadas en IPv6
    "64:ff9b::a9fe:a9fe",       # NAT64 hacia 169.254.169.254
])
def test_forbidden_addresses(ip):
    assert ip_is_blocked(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses_are_allowed(ip):
    assert not ip_is_blocked(ip)


# --- Normalización del host ---------------------------------------------------------------

@pytest.mark.parametrize("url, authority", [
    ("https://API.Example.COM/v1", "api.example.com"),
    ("https://api.example.com:443/", "api.example.com"),
    ("http://api.example.com:80", "api.example.com"),
    ("https://api.example.com:8443", "api.example.com:8443"),
    ("https://bücher.example/", "xn--bcher-kva.example"),
    ("http://[2606:4700::1]:8080/", "[2606:4700::1]:8080"),
])
def test_authority_is_normalized(url, authority):
    assert authority_of(url) == authority


@pytest.mark.parametrize("url, reason", [
    ("ftp://example.com/", "invalid_url"),
    ("https://user:pw@example.com/", "userinfo_in_url"),
    ("https:///sin-host", "invalid_url"),
    ("https://example.com:99999/", "invalid_port"),
])
def test_invalid_urls(url, reason):
    with pytest.raises(BlockedDestination) as exc:
        authority_of(url)
    assert exc.value.reason == reason


# --- El cliente ------------------------------------------------------------------------------

def _resolver(*ips):
    calls = []

    def resolve(host, port):
        calls.append(host)
        return list(ips)
    resolve.calls = calls
    return resolve


@pytest.mark.parametrize("url", [
    "https://otro.example.com/",          # otro host
    "https://sub.api.example.com/",       # un subdominio del verificado
    "https://example.com/",               # el dominio padre
    "https://api.example.com:8443/",      # otro puerto
])
def test_only_the_exact_host_is_allowed(url):
    client = SafeClient(Target("api.example.com"), resolver=_resolver("93.184.216.34"))
    with pytest.raises(BlockedDestination) as exc:
        client.get(url)
    assert exc.value.reason == "host_not_allowed"


@pytest.mark.parametrize("ips", [["10.0.0.5"], ["93.184.216.34", "169.254.169.254"], ["::ffff:127.0.0.1"]])
def test_any_forbidden_resolution_blocks(ips):
    seen = []
    client = SafeClient(Target("api.example.com"), resolver=_resolver(*ips), on_block=seen.append)
    with pytest.raises(BlockedDestination) as exc:
        client.get("https://api.example.com/")
    assert exc.value.reason == "private_address"
    assert seen and seen[0].reason == "private_address"   # se avisa para la bitácora


def test_ip_literal_in_private_range_is_blocked():
    client = SafeClient(Target("169.254.169.254"))
    with pytest.raises(BlockedDestination):
        client.get("http://169.254.169.254/latest/meta-data/")


def test_connection_is_pinned_to_the_validated_ip(monkeypatch):
    # DNS rebinding: aunque el DNS cambiara entre la validación y la conexión,
    # se conecta a la IP ya validada, resuelta una sola vez.
    connected = []

    def fake_connect(address, timeout=None):
        connected.append(address)
        raise OSError("sin red en la prueba")

    monkeypatch.setattr(safe_http.socket, "create_connection", fake_connect)
    resolver = _resolver("93.184.216.34")
    client = SafeClient(Target("api.example.com"), resolver=resolver)
    with pytest.raises(FetchError) as exc:
        client.get("http://api.example.com/x")
    assert exc.value.reason == "connection_error"
    assert connected == [("93.184.216.34", 80)] and resolver.calls == ["api.example.com"]


def test_dns_failure_is_a_fetch_error():
    def broken(host, port):
        raise FetchError("dns_error")
    with pytest.raises(FetchError, match="dns_error"):
        SafeClient(Target("api.example.com"), resolver=broken).get("https://api.example.com/")


# --- Contra un servidor real (excepción de laboratorio) ------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        port = self.server.server_address[1]
        routes = {
            "/ok": (200, {}, b"hola"),
            "/grande": (200, {}, b"x" * 5000),
            "/fuera": (302, {"Location": "http://evil.example.com/robar"}, b""),
            "/metadatos": (302, {"Location": "http://169.254.169.254/latest/"}, b""),
            "/adentro": (302, {"Location": "/ok"}, b""),
            "/bucle": (302, {"Location": f"http://127.0.0.1:{port}/bucle"}, b""),
            "/ua": (200, {}, self.headers.get("User-Agent", "").encode()),
        }
        status, headers, body = routes.get(self.path, (404, {}, b"no"))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_loopback_server_is_blocked_without_the_lab_exception(server):
    with pytest.raises(BlockedDestination, match="private_address"):
        SafeClient(Target(server)).get(f"http://{server}/ok")


def test_lab_exception_reaches_only_that_target(server):
    client = SafeClient(Target(server, lab=True))
    response = client.get(f"http://{server}/ok")
    assert (response.status, response.body) == (200, b"hola")
    other_port = server.rsplit(":", 1)[0] + ":1"
    with pytest.raises(BlockedDestination, match="host_not_allowed"):
        client.get(f"http://{other_port}/ok")


@pytest.mark.parametrize("path", ["/fuera", "/metadatos"])
def test_redirects_off_the_host_are_blocked(server, path):
    with pytest.raises(BlockedDestination, match="host_not_allowed"):
        SafeClient(Target(server, lab=True)).get(f"http://{server}{path}")


def test_redirects_on_the_same_host_are_followed(server):
    response = SafeClient(Target(server, lab=True)).get(f"http://{server}/adentro")
    assert response.body == b"hola" and len(response.redirects) == 1


def test_redirect_loops_stop(server):
    with pytest.raises(BlockedDestination, match="too_many_redirects"):
        SafeClient(Target(server, lab=True)).get(f"http://{server}/bucle")


def test_big_responses_are_truncated(server):
    response = SafeClient(Target(server, lab=True)).get(f"http://{server}/grande", max_bytes=100)
    assert len(response.body) == 100 and response.truncated


def test_traffic_is_identifiable(server):
    assert SafeClient(Target(server, lab=True)).get(f"http://{server}/ua").body.startswith(b"Kotaro-Scanner/")


# --- Nadie más abre conexiones -----------------------------------------------------------------------

def test_no_other_module_opens_network_connections():
    app_dir = Path(__file__).resolve().parent.parent / "app"
    forbidden = re.compile(r"^\s*(import|from)\s+(socket|http\.client|urllib\.request|httpx|requests|aiohttp)\b", re.M)
    offenders = [str(p.relative_to(app_dir)) for p in app_dir.rglob("*.py")
                 if p.name not in ("safe_http.py", "egress_proxy.py") and forbidden.search(p.read_text(encoding="utf-8"))]
    # egress_proxy.py es el proxy de los escáneres (fase 8): aplica las mismas reglas con las funciones de safe_http.
    assert offenders == [], f"Solo security/safe_http.py y security/egress_proxy.py pueden abrir conexiones: {offenders}"


def test_socket_module_is_the_real_one():
    assert safe_http.socket is socket
