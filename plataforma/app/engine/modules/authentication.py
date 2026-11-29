"""Módulo de autenticación (OWASP API2; hindama RF-54).

1. Operaciones protegidas que responden con éxito **sin credenciales**
   (authentication.no_auth_required).
2. ...o con un token vacío, inválido o con la **firma alterada**
   (authentication.invalid_token_accepted).
3. JWT de las identidades firmados con un **secreto débil** conocido
   (authentication.weak_token_secret). Se comprueba sin enviar peticiones:
   se verifica la firma localmente contra una lista de secretos comunes.

Solo lectura: únicamente operaciones GET (RF-48). Una operación protegida es
una con política confirmada distinta de `public`.
"""

from __future__ import annotations

import warnings

import jwt

from ..runner import Cell, CellResult, Module, RunContext
from ._util import detection, evidence, fill, generic_answer, ok, path_params, resource_values

# Secretos de firma que aparecen una y otra vez en tutoriales, plantillas y APIs de ejemplo.
WEAK_SECRETS = ("secret", "random", "changeme", "password", "123456", "jwt_secret", "secretkey", "secret-key",
                "your-256-bit-secret", "supersecret", "mysecret", "default", "key", "test", "admin", "token",
                "s3cr3t", "development", "dev", "jwtsecret", "SECRET_KEY", "flask-secret", "django-insecure")


def _sample_values(ctx: RunContext, op) -> dict | None:
    """Para probar sin credenciales una ruta con parámetros hace falta un valor real (de cualquier identidad)."""
    values = {}
    for name in path_params(op.path):
        rp = next((p for p in op.resource_parameters if p["name"] == name), None)
        found = resource_values(ctx, rp["type"]) if rp else []
        if not found:
            return None
        values[name] = found[0][0]
    return values


def _tamper(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    sig = parts[2]
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    return ".".join(parts[:2] + [flipped])


class AuthenticationModule(Module):
    name = "authentication"
    risky = False

    def _protected(self, ctx: RunContext):
        return [op for op in ctx.operations if op.method == "GET" and op.policy != "public"]

    def requirements(self, ctx):
        return None if self._protected(ctx) or ctx.identities else "no hay operaciones GET protegidas"

    def plan(self, ctx: RunContext):
        anonymous = ctx.anonymous()
        for op in self._protected(ctx):
            values = _sample_values(ctx, op)
            if values is not None:
                yield Cell(self.name, op, anonymous, {"values": values})
        for identity in ctx.identities:
            if identity.auth_type in ("bearer", "login") and not identity.anonymous:
                yield Cell(self.name, None, identity, {"check": "weak_secret"})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        if cell.data.get("check") == "weak_secret":
            return self._weak_secret(ctx, cell)
        op = cell.operation
        path = fill(op.path, cell.data["values"])
        detections = []
        response = ctx.raw_request("GET", path, headers={"Accept": "application/json"})
        if generic_answer(ctx, "GET", op.path, None, response):
            return CellResult("skipped", "401 o 403 sin credenciales válidas",
                              "la API responde lo mismo a una ruta que no existe: el 2xx no prueba nada")
        if ok(response):
            detections.append(detection("authentication.no_auth_required", "high",
                                        f"GET {op.path} responde sin credenciales",
                                        evidence("GET", path, response)))
        else:
            sample = self._token_sample(ctx)
            probes = [("vacío", "Bearer "), ("inválido", "Bearer kotaro.invalid.token")]
            if sample and _tamper(sample):
                probes.append(("con la firma alterada", f"Bearer {_tamper(sample)}"))
            for label, value in probes:
                headers = {"Accept": "application/json", "Authorization": value}
                r = ctx.raw_request("GET", path, headers=headers)
                if ok(r) and not generic_answer(ctx, "GET", op.path, None, r):
                    detections.append(detection("authentication.invalid_token_accepted", "critical",
                                                f"GET {op.path} acepta un token {label}",
                                                evidence("GET", path, r, request_headers=headers)))
                    break
        observed = f"sin credenciales: {response.status}"
        return CellResult("fail" if detections else "pass", "401 o 403 sin credenciales válidas", observed, detections)

    def _token_sample(self, ctx: RunContext) -> str | None:
        for identity in ctx.identities:
            if identity.anonymous or identity.expired or identity.auth_type not in ("bearer", "login"):
                continue
            try:
                auth = ctx.session_headers(identity).get("Authorization", "")
            except Exception:  # noqa: BLE001 - una identidad sin sesión no impide probar con las demás
                continue
            if auth.startswith("Bearer ") and auth.count(".") == 2:
                return auth[7:]
        return None

    def _weak_secret(self, ctx: RunContext, cell: Cell) -> CellResult:
        auth = ctx.session_headers(cell.identity).get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return CellResult("skipped", "JWT HMAC", "el token no es un JWT")
        if header.get("alg") not in ("HS256", "HS384", "HS512"):
            return CellResult("pass", "secreto robusto", f"alg {header.get('alg')}: no es HMAC")
        for secret in WEAK_SECRETS:
            try:
                with warnings.catch_warnings():   # los secretos de la lista son cortos a propósito
                    warnings.simplefilter("ignore")
                    jwt.decode(token, secret, algorithms=[header["alg"]],
                               options={"verify_exp": False, "verify_aud": False, "verify_iss": False,
                                        "verify_nbf": False})
            except jwt.InvalidSignatureError:
                continue
            except jwt.PyJWTError:
                continue
            masked = secret[0] + "*" * (len(secret) - 1)
            ev = {"note": f"La firma del token se verifica con un secreto común ({masked}, {len(secret)} caracteres)",
                  "token_header": header}
            return CellResult("fail", "secreto robusto", "secreto de firma adivinable",
                              [detection("authentication.weak_token_secret", "critical",
                                         "El secreto de firma de los tokens es débil o conocido", ev)])
        return CellResult("pass", "secreto robusto", f"ningún secreto común de {len(WEAK_SECRETS)} verifica la firma")

