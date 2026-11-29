"""Utilidades de los módulos: evidencia enmascarada, rutas con parámetros y JSON."""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from ...security.safe_http import Response

_PARAM = re.compile(r"\{([^{}/]+)\}")
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"}
BODY_LIMIT = 2048
_TOKENISH = re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")


def path_params(path: str) -> list[str]:
    return _PARAM.findall(path)


def fill(path: str, values: dict[str, str]) -> str | None:
    """Sustituye los parámetros de ruta; None si falta alguno."""
    missing = [p for p in path_params(path) if p not in values]
    if missing:
        return None
    return _PARAM.sub(lambda m: _quote(str(values[m.group(1)])), path)


def _quote(value: str) -> str:
    from urllib.parse import quote
    return quote(value, safe="")


def mask(text: str) -> str:
    """Enmascara JWT y valores de credenciales en un texto (cuerpos de respuesta)."""
    return _TOKENISH.sub(lambda m: m.group(1)[:10] + "…[enmascarado]", text)


def evidence(method: str, path: str, response: Response | None, *, request_headers: dict | None = None,
             request_body: str | None = None, note: str | None = None) -> dict:
    """Petición y respuesta que reproducen el hallazgo, con credenciales enmascaradas y cuerpo truncado."""
    headers = {k: ("[enmascarado]" if k.lower() in SENSITIVE_HEADERS else v[:200])
               for k, v in (request_headers or {}).items()}
    out: dict[str, Any] = {"request": {"method": method, "path": path[:500], "headers": headers}}
    if request_body:
        out["request"]["body"] = mask(request_body[:BODY_LIMIT])
    if response is not None:
        kept = {k: v[:200] for k, v in response.headers.items()
                if k not in SENSITIVE_HEADERS and k in ("content-type", "server", "x-powered-by", "location",
                                                         "access-control-allow-origin",
                                                         "access-control-allow-credentials", "retry-after")}
        body = mask(response.text(BODY_LIMIT))
        out["response"] = {"status": response.status, "headers": kept, "body": body,
                           "truncated": response.truncated or len(response.body) > BODY_LIMIT}
    if note:
        out["note"] = note[:300]
    return out


def json_of(response: Response) -> Any:
    try:
        return json.loads(response.body or b"null")
    except (ValueError, RecursionError):   # un JSON anidado miles de niveles es una respuesta hostil, no un dato
        return None


def ok(response: Response) -> bool:
    return 200 <= response.status < 300


def detection(finding_type: str, severity: str, title: str, ev: dict) -> dict:
    return {"finding_type": finding_type, "severity": severity, "title": title[:200], "evidence": ev}


def resource_values(ctx, rtype: str, identity_id=None, exclude_identity=None) -> list[tuple[str, Any]]:
    """(valor, id de la identidad dueña) de los recursos de un tipo."""
    return [(r["value"], r["identity_id"]) for r in ctx.resources
            if r["resource_type"] == rtype
            and (identity_id is None or r["identity_id"] == identity_id)
            and (exclude_identity is None or r["identity_id"] != exclude_identity)]


def values_for(ctx, op, identity_id) -> dict[str, str] | None:
    """Valores de los parámetros de ruta de `op` usando recursos de la identidad (si tiene)."""
    values = {}
    for name in path_params(op.path):
        rp = next((p for p in op.resource_parameters if p["name"] == name), None)
        if rp is None:
            return None
        own = resource_values(ctx, rp["type"], identity_id=identity_id)
        if not own:
            return None
        values[name] = own[0][0]
    return values


def active(identities: Iterable) -> list:
    return [i for i in identities if not i.anonymous and not i.expired]


def match_operation(ctx, method: str, url_or_path: str):
    """La operación del contrato que corresponde a una URL que encontró un escáner (o None)."""
    from urllib.parse import urlsplit
    path = urlsplit(url_or_path).path or "/"
    base = urlsplit(ctx.project["base_url"]).path.rstrip("/")
    if base and path.startswith(base):
        path = path[len(base):] or "/"
    best = None
    for op in ctx.operations:
        if op.method != method.upper():
            continue
        pattern = "^" + _PARAM.sub("[^/]+", re.escape(op.path).replace(r"\{", "{").replace(r"\}", "}")) + "/?$"
        if re.match(pattern, path):
            # Lo más específico gana: /books/v1/new antes que /books/v1/{title}.
            if best is None or len(path_params(op.path)) < len(path_params(best.path)):
                best = op
    return best


SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
                "informational": "info", "info": "info", "unknown": "info"}


def control_path(op_path: str) -> str:
    """Una ruta de la misma operación que no puede existir (para comparar con la respuesta real)."""
    import uuid
    marker = f"kotaro-control-{uuid.uuid4().hex[:12]}"
    if path_params(op_path):
        return fill(op_path, {p: marker for p in path_params(op_path)})
    return op_path.rstrip("/") + "/" + marker


def generic_answer(ctx, method: str, op_path: str, identity, response) -> bool:
    """True si la API responde EXACTAMENTE lo mismo (2xx y el mismo cuerpo) a un recurso inexistente.

    Una SPA, un comodín o un proxy delante que contestan 200 con la misma página a cualquier ruta
    harían que un "200 sin credenciales" o un "200 a un recurso ajeno" parezcan fallas críticas.
    Si la respuesta es la misma que la de algo que no existe, no prueba nada.
    """
    from ...security.safe_http import BlockedDestination, FetchError
    if not ok(response):
        return False
    cache = ctx.__dict__.setdefault("_generic_answers", {})
    key = (method, op_path, getattr(identity, "id", None))
    if key not in cache:
        headers = {"Accept": "application/json"}
        body = b"{}" if method in ("POST", "PUT", "PATCH") else None
        if body:
            headers["Content-Type"] = "application/json"
        try:
            control = (ctx.raw_request(method, control_path(op_path), headers=headers, body=body)
                       if identity is None or identity.anonymous
                       else ctx.request(method, control_path(op_path), identity, headers=headers, body=body))
        except (FetchError, BlockedDestination):
            control = None
        cache[key] = control if control is not None and ok(control) else None
    control = cache[key]
    # Dos cuerpos vacíos (204) no dicen nada: no se descarta un hallazgo por eso.
    return control is not None and bool(response.body) and control.body == response.body
