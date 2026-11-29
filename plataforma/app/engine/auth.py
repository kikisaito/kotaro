"""Autenticarse en la API del usuario como una identidad de prueba (fase 5; hindama RF-28 a RF-34).

Cinco formas:
    none    la identidad anónima: no envía nada
    bearer  Authorization: Bearer <token>
    cookie  Cookie: <field_name>=<valor>
    header  <field_name>: <valor>
    login   usuario y contraseña contra la operación de login del contrato;
            del cuerpo de la respuesta se toma el token (o la cookie de sesión)

La credencial se guarda cifrada (AES-256-GCM, AAD = propósito + id de la
identidad) y solo se descifra en memoria, aquí. Nunca se devuelve completa ni
se registra: hacia afuera solo salen los últimos caracteres (`suffix`).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie

from ..security.crypto import decrypt, encrypt
from ..security.safe_http import FetchError, SafeClient

PURPOSE = "identity_credential"
TOKEN_FIELDS = ("access_token", "auth_token", "token", "jwt", "id_token", "accessToken", "authToken")
# Cabeceras que una identidad no puede fijar: romperían la petición o la guardia.
FORBIDDEN_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection", "cookie",
                     "upgrade", "te", "trailer", "proxy-authorization", "x-forwarded-for", "x-forwarded-host",
                     "x-real-ip", "forwarded"}


class AuthError(Exception):
    """No se pudo autenticar. `reason` es estable y seguro de mostrar (nunca incluye la credencial)."""

    def __init__(self, reason: str, status: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def secret_of(auth_type: str, credential: dict) -> str:
    return credential.get("password" if auth_type == "login" else ("token" if auth_type == "bearer" else "value"), "")


def suffix_of(secret: str) -> str:
    """Lo único que se muestra: 4 caracteres si el secreto es largo, menos si es corto, nada si es muy corto."""
    if len(secret) >= 16:
        return secret[-4:]
    if len(secret) >= 8:
        return secret[-2:]
    return ""


def seal(identity_id: uuid.UUID, credential: dict, key: bytes | None = None) -> bytes:
    return encrypt(json.dumps(credential, separators=(",", ":")), purpose=PURPOSE, row_id=identity_id, key=key)


def unseal(identity_id: uuid.UUID, blob: bytes, key: bytes | None = None) -> dict:
    return json.loads(decrypt(blob, purpose=PURPOSE, row_id=identity_id, key=key))


@dataclass
class Session:
    """Lo que hay que añadir a cada petición para hablar como la identidad."""

    headers: dict[str, str] = field(default_factory=dict)

    def apply(self, headers: dict[str, str] | None = None) -> dict[str, str]:
        return {**(headers or {}), **self.headers}


@dataclass(frozen=True)
class LoginOperation:
    method: str
    url: str


def _find_token(body: object, path: str | None) -> str | None:
    if path:
        node = body
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node if isinstance(node, str) and node else None
    if isinstance(body, dict):
        for name in TOKEN_FIELDS:
            if isinstance(body.get(name), str) and body[name]:
                return body[name]
        for nested in ("data", "result"):
            found = _find_token(body.get(nested), None) if isinstance(body.get(nested), dict) else None
            if found:
                return found
    return None


def _session_cookie(set_cookie: str | None) -> str | None:
    if not set_cookie:
        return None
    try:
        jar = SimpleCookie()
        jar.load(set_cookie)
    except CookieError:
        return None
    pairs = [f"{k}={m.value}" for k, m in jar.items()]
    return "; ".join(pairs) or None


def open_session(auth_type: str, credential: dict, field_name: str | None, client: SafeClient,
                 login: LoginOperation | None = None) -> Session:
    """Credenciales listas para usar. Para `login`, hace el login (una petición)."""
    if auth_type == "none":
        return Session()
    if auth_type == "bearer":
        return Session({"Authorization": f"Bearer {credential['token']}"})
    if auth_type == "cookie":
        return Session({"Cookie": f"{field_name}={credential['value']}"})
    if auth_type == "header":
        return Session({field_name: credential["value"]})
    if auth_type != "login" or login is None:
        raise AuthError("login_operation_missing")

    body = {credential.get("username_field", "username"): credential["username"],
            credential.get("password_field", "password"): credential["password"]}
    try:
        response = client.request(login.method, login.url, body=json.dumps(body).encode(),
                                  headers={"Content-Type": "application/json", "Accept": "application/json"},
                                  max_bytes=64 * 1024)
    except FetchError as exc:
        raise AuthError(exc.reason) from None
    if not 200 <= response.status < 300:
        raise AuthError("login_rejected", response.status)
    try:
        payload = json.loads(response.body or b"null")
    except (ValueError, RecursionError):
        payload = None
    token = _find_token(payload, credential.get("token_field"))
    if token:
        return Session({"Authorization": f"Bearer {token}"})
    cookie = _session_cookie(response.headers.get("set-cookie"))
    if cookie:
        return Session({"Cookie": cookie})
    raise AuthError("token_not_found", response.status)
