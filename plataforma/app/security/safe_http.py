"""Cliente HTTP con guardia SSRF: lo único que envía peticiones hacia afuera (ADR-016).

Toda petición de la plataforma o del motor a una API de un usuario pasa por
aquí. Ningún otro módulo de app/ abre sockets ni usa clientes HTTP (lo
comprueba tests/test_safe_http.py). Por cada petición:

1. El host debe ser **exactamente** el permitido para esa petición (el host
   verificado del proyecto), ni su dominio padre ni otros subdominios.
2. Se resuelven todas sus IPs y se rechaza si **cualquiera** está en un rango
   prohibido: privadas, loopback, enlace local (incluidos los metadatos de la
   nube), CGNAT, multicast, reservadas, no especificadas, o IPv4 mapeadas en
   IPv6 que caen en esos rangos.
3. La conexión se **fija a la IP validada**, conservando el Host y el SNI: no
   hay una segunda resolución que un DNS malicioso pueda cambiar (rebinding).
4. Las redirecciones no se siguen solas: cada Location se valida igual y solo
   se sigue si sigue en el mismo host, como mucho 3 saltos.
5. Tiempos de espera (5 s conectar, 15 s leer) y tamaño máximo de respuesta,
   leída por partes y cortada.
6. User-Agent identificable, para que el dueño de la API sepa qué tráfico es.

Modo laboratorio: los destinos de KOTARO_LAB_TARGETS (host:puerto exactos)
pueden estar en la red privada de Docker. Solo esos, solo con el modo activo.

Implementado sobre http.client y ssl de la biblioteca estándar, sin clientes
de terceros: así queda bajo control exactamente a qué IP se conecta.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import urljoin, urlsplit

USER_AGENT = "Kotaro-Scanner/0.3 (+auditoria de seguridad autorizada por el dueno de la API)"
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
TOTAL_TIMEOUT = 30.0      # tiempo máximo de una respuesta completa, aunque llegue de a poco
MAX_REDIRECTS = 3
DEFAULT_MAX_BYTES = 1024 * 1024
_REDIRECTS = {301, 302, 303, 307, 308}
_LABEL = __import__("re").compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Además de lo que ipaddress ya considera no global.
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15",
    "fd00:ec2::254/128", "64:ff9b::/96", "2002::/16",
)]


class BlockedDestination(Exception):
    """El destino no está permitido. `reason` es estable y va a la bitácora."""

    def __init__(self, reason: str, host: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.host = host


class FetchError(Exception):
    """No se pudo completar la petición (DNS, conexión, TLS, tiempo de espera)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Target:
    """A dónde se permite ir: host[:puerto] exacto, y si es un destino de laboratorio."""

    authority: str          # "api.example.com" o "nginx:8443" (como projects.host)
    lab: bool = False       # solo True si el modo laboratorio está activo y el destino está en la lista


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    truncated: bool = False
    redirects: list[str] = field(default_factory=list)

    def text(self, limit: int | None = None) -> str:
        data = self.body if limit is None else self.body[:limit]
        return data.decode("utf-8", errors="replace")


def ip_is_blocked(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_unspecified \
            or addr.is_loopback or addr.is_link_local or addr.is_private:
        return True
    return any(addr in net for net in _EXTRA_BLOCKED if net.version == addr.version)


def split_authority(authority: str) -> tuple[str, int | None]:
    """'api.example.com:8443' -> ('api.example.com', 8443); '[::1]:80' -> ('::1', 80)."""
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else None
    host, sep, port = authority.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host, int(port)
    return authority, None


def authority_of(url: str) -> str:
    """El host[:puerto] de una URL, normalizado como projects.host (minúsculas, IDNA, sin puerto por defecto)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise BlockedDestination("invalid_url")
    if parts.username or parts.password:
        raise BlockedDestination("userinfo_in_url")
    host = parts.hostname.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii") if not _is_ip(host) else host
    except UnicodeError:
        raise BlockedDestination("invalid_host") from None
    # Un nombre DNS válido (RFC 1035): ≤ 253 caracteres, etiquetas de 1 a 63 con letras, dígitos y guiones.
    if not _is_ip(host) and (len(host) > 253 or not all(_LABEL.fullmatch(label) for label in host.split("."))):
        raise BlockedDestination("invalid_host")
    try:
        port = parts.port
    except ValueError:
        raise BlockedDestination("invalid_port") from None
    default = 443 if parts.scheme == "https" else 80
    if port is None or port == default:
        return host if ":" not in host else f"[{host}]"
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


Resolver = Callable[[str, int], Iterable[str]]


def _lab_tls() -> ssl.SSLContext:
    """Solo para destinos de laboratorio: sus certificados son autofirmados (nginx/gen-dev-cert.sh)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501 - únicamente Target(lab=True), con el modo laboratorio activo
    return ctx


def system_resolver(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise FetchError("dns_error") from None
    return sorted({info[4][0] for info in infos})


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), timeout=CONNECT_TIMEOUT)
        self.sock.settimeout(self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self._ctx = context

    def connect(self) -> None:
        raw = socket.create_connection((self._ip, self.port), timeout=CONNECT_TIMEOUT)
        raw.settimeout(self.timeout)
        # SNI y verificación del certificado contra el host, no contra la IP.
        self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)


class SafeClient:
    def __init__(self, target: Target, *, resolver: Resolver = system_resolver,
                 tls_context: ssl.SSLContext | None = None, on_block: Callable[[BlockedDestination], None] | None = None):
        self.target = target
        self._resolver = resolver
        self._tls = tls_context or (_lab_tls() if target.lab else ssl.create_default_context())
        self._on_block = on_block

    def _check(self, url: str) -> tuple[str, str, int, str, str]:
        """Valida la URL y devuelve (scheme, host, puerto, ip, ruta) o lanza BlockedDestination."""
        parts = urlsplit(url)
        authority = authority_of(url)
        if authority != self.target.authority:
            raise BlockedDestination("host_not_allowed", authority)
        host, _ = split_authority(authority)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        ips = list(self._resolver(host, port)) if not _is_ip(host) else [host]
        if not ips:
            raise FetchError("dns_error")
        if not self.target.lab:
            blocked = [ip for ip in ips if ip_is_blocked(ip)]
            if blocked:
                raise BlockedDestination("private_address", authority)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        return parts.scheme, host, port, ips[0], path

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None, body: bytes | None = None,
                max_bytes: int = DEFAULT_MAX_BYTES, follow_redirects: bool = True) -> Response:
        hops: list[str] = []
        current = url
        while True:
            try:
                scheme, host, port, ip, path = self._check(current)
            except BlockedDestination as exc:
                if self._on_block is not None:
                    self._on_block(exc)
                raise
            response = self._send(scheme, host, port, ip, path, method, headers or {}, body, max_bytes)
            response.redirects = hops
            if not (follow_redirects and response.status in _REDIRECTS and "location" in response.headers):
                return response
            if len(hops) >= MAX_REDIRECTS:
                raise BlockedDestination("too_many_redirects", self.target.authority)
            current = urljoin(current, response.headers["location"])
            hops.append(current)
            if response.status == 303:
                method, body = "GET", None

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def _send(self, scheme, host, port, ip, path, method, headers, body, max_bytes) -> Response:
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, port, ip, READ_TIMEOUT, self._tls)
        else:
            conn = _PinnedHTTPConnection(host, port, ip, READ_TIMEOUT)
        sent = {"User-Agent": USER_AGENT, "Accept": "*/*", **headers}
        try:
            deadline = time.monotonic() + TOTAL_TIMEOUT
            conn.request(method, path, body=body, headers=sent)
            raw = conn.getresponse()
            # Por partes y con un tiempo TOTAL: un servidor que manda un byte cada medio segundo nunca
            # dispara el timeout de lectura (que es por operación) y retendría al motor indefinidamente.
            chunks, size = [], 0
            while size <= max_bytes:
                if time.monotonic() > deadline:
                    raise FetchError("timeout")
                chunk = raw.read1(min(65536, max_bytes + 1 - size)) if hasattr(raw, "read1") else raw.read(
                    min(65536, max_bytes + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            data = b"".join(chunks)
            resp_headers = {k.lower(): v for k, v in raw.getheaders()}
            truncated = len(data) > max_bytes
            return Response(raw.status, resp_headers, data[:max_bytes], f"{scheme}://{host}:{port}{path}", truncated)
        except ssl.SSLError:
            raise FetchError("tls_error") from None
        except socket.timeout:
            raise FetchError("timeout") from None
        except (OSError, http.client.HTTPException):
            raise FetchError("connection_error") from None
        finally:
            conn.close()


class InternalClient:
    """Cliente para los servicios internos del motor (fase 8): el control del proxy de salida, la API
    de ZAP y el runner de Nuclei, en la red scannernet.

    Solo http:// y solo las autoridades exactas de `allowed` (nombres de servicio de Docker, fijados en
    la configuración del worker, nunca por el usuario). No aplica la guardia de IPs privadas porque esos
    servicios viven en la red privada a propósito; no sigue redirecciones.
    """

    def __init__(self, allowed: Iterable[str], *, timeout: float = 30.0):
        self._allowed = frozenset(allowed)
        self._timeout = timeout

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None, body: bytes | None = None,
                max_bytes: int = 16 * 1024 * 1024, timeout: float | None = None) -> Response:
        parts = urlsplit(url)
        authority = f"{parts.hostname}:{parts.port}" if parts.hostname and parts.port else None
        if parts.scheme != "http" or authority not in self._allowed or parts.username or parts.password:
            raise BlockedDestination("internal_service_not_allowed", authority)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout or self._timeout)
        try:
            conn.request(method, path, body=body, headers={"User-Agent": USER_AGENT, **(headers or {})})
            raw = conn.getresponse()
            data = raw.read(max_bytes + 1)
            return Response(raw.status, {k.lower(): v for k, v in raw.getheaders()}, data[:max_bytes], url,
                            len(data) > max_bytes)
        except socket.timeout:
            raise FetchError("timeout") from None
        except (OSError, http.client.HTTPException):
            raise FetchError("connection_error") from None
        finally:
            conn.close()
