"""IP real del usuario por la cabecera firmada del BFF (despliegue Vercel → Railway)."""
import pytest

from app.config import ConfigError
from app.security.client_ip import BffClientIp

KEY = "k" * 40


def _seen(key, headers, remote="203.0.113.250"):
    """REMOTE_ADDR que ve la app tras el middleware, y si las cabeceras llegan a la app."""
    captured = {}

    def inner(environ, start_response):
        captured.update(environ)
        start_response("200 OK", [])
        return [b""]

    environ = {"REMOTE_ADDR": remote}
    for name, value in headers.items():
        environ["HTTP_" + name.upper().replace("-", "_")] = value
    BffClientIp(inner, key)(environ, lambda *a: None)
    return captured


def test_valid_key_sets_the_client_ip():
    env = _seen(KEY, {"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": "198.51.100.7"})
    assert env["REMOTE_ADDR"] == "198.51.100.7"
    # Las cabeceras no siguen hacia la app.
    assert "HTTP_X_KOTARO_BFF_KEY" not in env and "HTTP_X_KOTARO_CLIENT_IP" not in env


def test_ipv6_is_accepted():
    env = _seen(KEY, {"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": "2001:db8::1"})
    assert env["REMOTE_ADDR"] == "2001:db8::1"


@pytest.mark.parametrize("headers", [
    {"X-Kotaro-BFF-Key": "otra-clave-cualquiera-de-40-caracteres!!", "X-Kotaro-Client-IP": "198.51.100.7"},
    {"X-Kotaro-Client-IP": "198.51.100.7"},
    {"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": "no-es-una-ip"},
    {"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": "198.51.100.7, 10.0.0.1"},
    {"X-Kotaro-BFF-Key": KEY},
])
def test_without_a_valid_key_and_ip_nothing_changes(headers):
    assert _seen(KEY, headers)["REMOTE_ADDR"] == "203.0.113.250"


def test_without_configured_key_the_headers_are_ignored():
    env = _seen(None, {"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": "198.51.100.7"})
    assert env["REMOTE_ADDR"] == "203.0.113.250"


def test_short_key_refuses_to_start(monkeypatch):
    monkeypatch.setenv("BFF_CLIENT_IP_KEY", "corta")
    with pytest.raises(ConfigError):
        BffClientIp.from_env(lambda e, s: [])


def test_the_rate_limit_uses_the_signed_ip(api, monkeypatch):
    """De punta a punta: con la clave, dos IPs de usuario distintas tienen cupos distintos."""
    app = api.client.application
    original = app.wsgi_app
    # El middleware va por fuera de ProxyFix: se reaplica con la clave de prueba.
    app.wsgi_app = BffClientIp(original, KEY)
    try:
        # El login también limita por usuario: un usuario distinto por IP.
        def login(ip, user="nadie_xyz"):
            return api.client.post("/auth/login", json={"username": user, "password": "x" * 12},
                                   headers={"X-Kotaro-BFF-Key": KEY, "X-Kotaro-Client-IP": ip},
                                   environ_base={"REMOTE_ADDR": "198.18.0.1"})
        statuses_a = [login("198.51.100.10").status_code for _ in range(7)]
        assert 429 in statuses_a
        assert login("198.51.100.11", "otro_xyz").status_code != 429
    finally:
        app.wsgi_app = original
