"""Proxy de salida de los escáneres (ADR-016, punto 3; fase 8).

ZAP y Nuclei viven en la red `scannernet`, que no tiene salida (internal) ni
DNS externo. Lo único que alcanzan es este proxy, que está en esa red y en
`platformegress`. Aplica las mismas reglas que safe_http, pero a conexiones
que abren programas que no son nuestros:

- **Permisos por ejecución** (grants): el worker, antes de lanzar un
  escáner, pide al puerto de control un permiso para el host verificado de
  la ejecución en curso. El permiso es un token aleatorio que el escáner usa
  como credencial del proxy (Proxy-Authorization: Basic kotaro:<token>).
  Sin token válido: 407. Vencido o revocado: 407.
- **Solo el destino exacto** del permiso: esquema, host y puerto de la URL
  base del proyecto. CONNECT solo si la API es https; peticiones absolutas
  (GET http://...) solo si es http. Cualquier otro destino: 403 y queda
  anotado en el permiso (el worker lo pasa a la bitácora y al SIEM).
- **Las IPs se validan** como en safe_http (privadas, loopback, metadatos,
  CGNAT...) y la conexión se fija a la IP validada. Los destinos de
  laboratorio solo con el modo laboratorio activo y en KOTARO_LAB_TARGETS.
- **Límites**: conexiones simultáneas por permiso, conexiones totales
  (≈ peticiones), ritmo de conexiones por segundo, bytes y duración (el
  permiso vence con la ejecución). Dentro de un túnel TLS el proxy no ve
  peticiones sueltas: ahí el ritmo lo limitan las opciones del escáner
  (retardo de ZAP, -rate-limit de Nuclei), que fija el worker.

Puertos: 3128 (proxy, para los escáneres) y 3129 (control, solo con el
token PROXY_CONTROL_TOKEN que conoce el worker).

Junto con safe_http.py, es el único archivo de app/ que abre sockets (lo
comprueba tests/test_safe_http.py).
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import secrets
import select
import socket
import socketserver
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

from .safe_http import BlockedDestination, FetchError, _is_ip, authority_of, ip_is_blocked, split_authority, \
    system_resolver

log = logging.getLogger("kotaro.egress")

HEADER_LIMIT = 16 * 1024
IDLE_TIMEOUT = 30.0
CONNECT_TIMEOUT = 5.0
MAX_GRANT_SECONDS = 35 * 60
BLOCKED_KEPT = 50
QUEUE_SECONDS = 15.0
HEADER_SECONDS = 10.0      # tiempo TOTAL para recibir las cabeceras (no por byte): corta el slowloris


@dataclass
class Grant:
    id: str
    token: str
    scheme: str
    host: str
    port: int
    lab: bool
    expires_at: float
    rps: float
    max_connections: int
    max_concurrent: int = 24
    max_bytes: int = 512 * 1024 * 1024
    connections: int = 0
    active: int = 0
    bytes: int = 0
    revoked: bool = False
    blocked: list = field(default_factory=list)
    _next_slot: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def authority(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"

    def summary(self) -> dict:
        return {"id": self.id, "authority": self.authority, "scheme": self.scheme, "connections": self.connections,
                "active": self.active, "bytes": self.bytes, "blocked": list(self.blocked),
                "revoked": self.revoked, "expires_in": max(0, round(self.expires_at - time.time()))}


class Denied(Exception):
    def __init__(self, status: int, reason: str, destination: str | None = None):
        super().__init__(reason)
        self.status, self.reason, self.destination = status, reason, destination


class Grants:
    """Permisos vigentes, en memoria. Si el proxy se reinicia, los escáneres en curso fallan (y el worker lo ve)."""

    def __init__(self, *, lab_mode: bool = False, lab_targets: tuple[str, ...] = (), clock=time.time):
        self._by_token: dict[str, Grant] = {}
        self._by_id: dict[str, Grant] = {}
        self._lock = threading.Lock()
        self.lab_mode, self.lab_targets, self._clock = lab_mode, lab_targets, clock

    def create(self, base_url: str, *, seconds: int, rps: float, max_connections: int) -> Grant:
        parts = urlsplit(base_url)
        authority = authority_of(base_url)     # valida esquema, host y puerto como safe_http
        host, port = split_authority(authority)
        port = port or (443 if parts.scheme == "https" else 80)
        lab = authority in self.lab_targets
        if lab and not self.lab_mode:
            raise BlockedDestination("lab_mode_disabled", authority)
        if not 0 < seconds <= MAX_GRANT_SECONDS or not 0 < rps <= 50 or not 0 < max_connections <= 20000:
            raise ValueError("invalid_limits")
        grant = Grant(uuid.uuid4().hex, secrets.token_urlsafe(32), parts.scheme, host, port, lab,
                      self._clock() + seconds, rps, max_connections)
        with self._lock:
            self._purge()
            self._by_token[grant.token] = grant
            self._by_id[grant.id] = grant
        return grant

    def revoke(self, grant_id: str) -> Grant | None:
        with self._lock:
            grant = self._by_id.get(grant_id)
            if grant is not None:
                grant.revoked = True
            return grant

    def get(self, grant_id: str) -> Grant | None:
        with self._lock:
            return self._by_id.get(grant_id)

    def by_credentials(self, header: str | None) -> Grant:
        if not header or not header.lower().startswith("basic "):
            raise Denied(407, "proxy_auth_required")
        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode()
            # Nuclei (v3.11) codifica la URL del proxy sin el host: "http://kotaro:<token>". Se acepta
            # igual: mismo usuario y mismo token, solo con el esquema delante.
            for prefix in ("http://", "https://"):
                if decoded.startswith(prefix):
                    decoded = decoded[len(prefix):]
            user, _, token = decoded.partition(":")
        except (ValueError, UnicodeDecodeError):
            raise Denied(407, "proxy_auth_invalid") from None
        with self._lock:
            grant = self._by_token.get(token)
        if grant is None or user != "kotaro":
            # Sin el token: solo lo que ayuda a diagnosticar un cliente mal configurado.
            raise Denied(407, "proxy_auth_invalid", f"user={user[:20]!r} token_len={len(token)}")
        if grant.revoked or self._clock() > grant.expires_at:
            raise Denied(407, "grant_expired")
        return grant

    def _purge(self) -> None:
        now = self._clock()
        for token, g in list(self._by_token.items()):
            if now > g.expires_at + 600:
                self._by_token.pop(token, None)
                self._by_id.pop(g.id, None)


# --- Decisión por petición ---------------------------------------------------------------------

def check_destination(grant: Grant, scheme: str, host: str, port: int, resolver=system_resolver) -> str:
    """IP validada a la que conectar, o Denied(403). Misma lógica que SafeClient._check.

    Un túnel (CONNECT) se permite al host y puerto exactos del permiso sea cual sea el esquema
    de la API: algunos escáneres (Nuclei) tunelizan también el tráfico http. El destino es el mismo.
    """
    host = host.rstrip(".").lower()
    destination = f"{scheme}://{host}:{port}"
    tunnel_ok = scheme == "https" and (host, port) == (grant.host, grant.port)
    if (scheme, host, port) != (grant.scheme, grant.host, grant.port) and not tunnel_ok:
        raise Denied(403, "host_not_allowed", destination)
    try:
        ips = [host] if _is_ip(host) else list(resolver(host, port))
    except FetchError:
        raise Denied(502, "dns_error", destination) from None
    if not ips:
        raise Denied(502, "dns_error", destination)
    if not grant.lab and any(ip_is_blocked(ip) for ip in ips):
        raise Denied(403, "private_address", destination)
    return ips[0]


def admit(grant: Grant, clock=time.time, sleep=time.sleep, queue_seconds: float = QUEUE_SECONDS) -> None:
    """Límites de la conexión nueva: totales, simultáneas, ritmo y bytes. Si entra, cuenta como activa.

    Con todas las conexiones simultáneas ocupadas, espera hasta `queue_seconds` a que se libere
    una (los escáneres abren ráfagas en paralelo y un 429 inmediato los hace abandonar el host).
    """
    waited = 0.0
    while True:
        with grant.lock:
            if grant.connections >= grant.max_connections:
                raise Denied(429, "limit_reached")
            if grant.bytes >= grant.max_bytes:
                raise Denied(429, "byte_limit_reached")
            if grant.active < grant.max_concurrent:
                now = clock()
                wait = grant._next_slot - now
                grant._next_slot = max(grant._next_slot, now) + 1.0 / grant.rps
                grant.connections += 1
                grant.active += 1
                break
        if waited >= queue_seconds:
            raise Denied(429, "too_many_connections")
        sleep(0.05)
        waited += 0.05
    if wait > 0:
        sleep(min(wait, 5.0))


def release(grant: Grant) -> None:
    with grant.lock:
        grant.active -= 1


# --- Servidor --------------------------------------------------------------------------------------

def _read_head(sock: socket.socket) -> tuple[bytes, bytes]:
    data = b""
    deadline = time.monotonic() + HEADER_SECONDS
    while b"\r\n\r\n" not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Denied(408, "header_timeout")
        sock.settimeout(min(IDLE_TIMEOUT, remaining))
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > HEADER_LIMIT:
            raise Denied(431, "headers_too_large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def _parse_head(head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        raise Denied(400, "bad_request") from None
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            raise Denied(400, "bad_request")
        headers.append((name.strip(), value.strip()))
    return method.upper(), target, version, headers


def _reply(sock: socket.socket, status: int, reason: str, extra: str = "") -> None:
    body = json.dumps({"code": reason}).encode()
    phrase = {400: "Bad Request", 403: "Forbidden", 408: "Request Timeout", 407: "Proxy Authentication Required", 429: "Too Many Requests",
              431: "Request Header Fields Too Large", 502: "Bad Gateway"}.get(status, "Error")
    head = (f"HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\nX-Kotaro-Proxy: {reason}\r\n{extra}\r\n")
    try:
        sock.sendall(head.encode() + body)
    except OSError:
        pass


def _relay(a: socket.socket, b: socket.socket, grant: Grant) -> None:
    sockets = [a, b]
    while True:
        readable, _, _ = select.select(sockets, [], [], IDLE_TIMEOUT)
        if not readable:
            return
        for s in readable:
            try:
                data = s.recv(65536)
            except OSError:
                return
            if not data:
                return
            grant.bytes += len(data)
            if grant.bytes > grant.max_bytes or grant.revoked:
                return
            (b if s is a else a).sendall(data)


class ProxyHandler(socketserver.BaseRequestHandler):
    server: "ProxyServer"

    def handle(self) -> None:
        client = self.request
        client.settimeout(IDLE_TIMEOUT)
        grant = None
        try:
            head, rest = _read_head(client)
            method, target, version, headers = _parse_head(head)
            auth = next((v for k, v in headers if k.lower() == "proxy-authorization"), None)
            grant = self.server.grants.by_credentials(auth)
            if method == "CONNECT":
                host, port = split_authority(target)
                if port is None:
                    raise Denied(400, "bad_request")
                ip = check_destination(grant, "https", host, port, self.server.resolver)
                upstream = self._open(grant, ip, port)
                try:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    if rest:
                        upstream.sendall(rest)
                    _relay(client, upstream, grant)
                finally:
                    release(grant)
                    upstream.close()
                return
            parts = urlsplit(target)
            if parts.scheme != "http" or not parts.hostname:
                raise Denied(400, "absolute_http_url_required")
            ip = check_destination(grant, "http", parts.hostname, parts.port or 80, self.server.resolver)
            upstream = self._open(grant, ip, parts.port or 80)
            try:
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                kept = [(k, v) for k, v in headers
                        if k.lower() not in ("proxy-authorization", "proxy-connection", "connection", "keep-alive")]
                lines = [f"{method} {path} {version}"] + [f"{k}: {v}" for k, v in kept] + ["Connection: close"]
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + rest)
                _relay(client, upstream, grant)
            finally:
                release(grant)
                upstream.close()
        except Denied as exc:
            if grant is not None and exc.status == 403:
                grant.blocked = (grant.blocked + [{"destination": exc.destination, "reason": exc.reason,
                                                   "at": round(time.time())}])[-BLOCKED_KEPT:]
            log.warning("egress_denied", extra={"reason": exc.reason, "grant": grant.id if grant else None,
                                                "destination": exc.destination})
            _reply(client, exc.status, exc.reason,
                   'Proxy-Authenticate: Basic realm="kotaro"\r\n' if exc.status == 407 else "")
        except (OSError, ValueError):
            return

    def _open(self, grant: Grant, ip: str, port: int) -> socket.socket:
        admit(grant)
        try:
            return socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT)
        except OSError:
            release(grant)
            raise Denied(502, "connection_error") from None


class ProxyServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, grants: Grants, resolver: Callable = system_resolver):
        self.grants, self.resolver = grants, resolver
        super().__init__(address, ProxyHandler)


class ControlHandler(socketserver.StreamRequestHandler):
    """POST /grants, GET /grants/{id}, DELETE /grants/{id}, GET /health. Siempre con Bearer."""

    server: "ControlServer"

    def handle(self) -> None:
        self.request.settimeout(10)
        try:
            head, rest = _read_head(self.request)
            method, target, _, headers = _parse_head(head)
            h = {k.lower(): v for k, v in headers}
            if target == "/health" and method == "GET":
                return self._send(200, {"status": "ok"})
            token = h.get("authorization", "")
            if not hmac.compare_digest(token.encode(), f"Bearer {self.server.token}".encode()):
                return self._send(401, {"code": "unauthorized"})
            length = int(h.get("content-length", "0") or 0)
            if length > 8192:
                return self._send(413, {"code": "too_large"})
            while len(rest) < length:
                chunk = self.request.recv(length - len(rest))
                if not chunk:
                    break
                rest += chunk
            grants = self.server.grants
            if method == "POST" and target == "/grants":
                body = json.loads(rest or b"{}")
                try:
                    grant = grants.create(str(body["base_url"]), seconds=int(body["seconds"]), rps=float(body["rps"]),
                                          max_connections=int(body["max_connections"]))
                except (KeyError, ValueError, TypeError):
                    return self._send(422, {"code": "validation_error"})
                except BlockedDestination as exc:
                    return self._send(403, {"code": exc.reason})
                return self._send(201, {**grant.summary(), "token": grant.token})
            if target.startswith("/grants/"):
                gid = target[len("/grants/"):]
                grant = grants.revoke(gid) if method == "DELETE" else grants.get(gid) if method == "GET" else None
                if grant is None:
                    return self._send(404, {"code": "not_found"})
                return self._send(200, grant.summary())
            return self._send(404, {"code": "not_found"})
        except (Denied, OSError, ValueError):
            return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.request.sendall(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                             f"Connection: close\r\n\r\n".encode() + body)


class ControlServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, grants: Grants, token: str):
        if len(token) < 32:
            raise ValueError("PROXY_CONTROL_TOKEN debe tener al menos 32 caracteres")
        self.grants, self.token = grants, token
        super().__init__(address, ControlHandler)


def main() -> None:  # pragma: no cover - lo cubre la prueba en vivo
    from ..config import _LAB_TARGET_RE, DEFAULT_LAB_TARGETS, _flag
    from ..logging_setup import setup_logging
    setup_logging()
    lab_mode = _flag("KOTARO_LAB_MODE")
    if lab_mode and os.environ.get("KOTARO_ENV", "development").strip().lower() == "production":
        raise SystemExit("KOTARO_LAB_MODE no se puede activar con KOTARO_ENV=production")
    targets: tuple[str, ...] = ()
    if lab_mode:
        raw = os.environ.get("KOTARO_LAB_TARGETS", "")
        targets = tuple(t.strip().lower() for t in raw.split(",") if t.strip()) or DEFAULT_LAB_TARGETS
        if not all(_LAB_TARGET_RE.fullmatch(t) for t in targets):
            raise SystemExit("KOTARO_LAB_TARGETS tiene un destino inválido")
    grants = Grants(lab_mode=lab_mode, lab_targets=targets)
    proxy = ProxyServer(("0.0.0.0", 3128), grants)          # nosec B104 - solo en scannernet
    control = ControlServer(("0.0.0.0", 3129), grants, os.environ["PROXY_CONTROL_TOKEN"])  # nosec B104
    threading.Thread(target=control.serve_forever, daemon=True).start()
    log.info("egress_proxy_started", extra={"lab_mode": lab_mode})
    proxy.serve_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
