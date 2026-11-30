"""IP real del usuario cuando la API está detrás del BFF del frontend en otra red.

En el despliegue con el frontend en Vercel y la API en Railway, todas las peticiones
del BFF llegan a la API desde las IPs de Vercel: los límites por IP (login,
registro) frenarían a todos los usuarios a la vez. El BFF manda la IP del usuario en
`X-Kotaro-Client-IP` junto con `X-Kotaro-BFF-Key`, un secreto compartido
(`BFF_CLIENT_IP_KEY`). Solo si el secreto coincide (comparación en tiempo constante)
y la IP es válida, se usa como REMOTE_ADDR; si no, queda la que resolvió ProxyFix.

Sin `BFF_CLIENT_IP_KEY` (despliegue con el gateway Nginx, como en Docker) el
middleware no hace nada: así nadie puede falsear su IP con esas cabeceras.
"""
from __future__ import annotations

import hmac
import ipaddress
import os

MIN_KEY_LENGTH = 32


class BffClientIp:
    def __init__(self, app, key: str | None):
        self.app = app
        self.key = key.encode() if key else None

    @classmethod
    def from_env(cls, app):
        key = os.environ.get("BFF_CLIENT_IP_KEY", "").strip()
        if key and len(key) < MIN_KEY_LENGTH:
            from ..config import ConfigError

            raise ConfigError(f"BFF_CLIENT_IP_KEY debe tener al menos {MIN_KEY_LENGTH} caracteres")
        return cls(app, key or None)

    def __call__(self, environ, start_response):
        if self.key:
            given = environ.pop("HTTP_X_KOTARO_BFF_KEY", "")
            ip = environ.pop("HTTP_X_KOTARO_CLIENT_IP", "").strip()
            if given and hmac.compare_digest(given.encode(), self.key) and _valid_ip(ip):
                environ["REMOTE_ADDR"] = ip
        return self.app(environ, start_response)


def trusted_proxy_hops() -> int:
    """Cuántos proxies hay delante de la API y añaden su IP a X-Forwarded-For (1 a 3)."""
    raw = os.environ.get("TRUSTED_PROXY_HOPS", "1").strip() or "1"
    if not raw.isdigit() or not 1 <= int(raw) <= 3:
        from ..config import ConfigError

        raise ConfigError("TRUSTED_PROXY_HOPS debe ser 1, 2 o 3")
    return int(raw)


def _valid_ip(value: str) -> bool:
    if not value or len(value) > 45:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
