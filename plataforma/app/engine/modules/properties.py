"""Propiedades de los objetos: BOPLA (OWASP API3; hindama RF-58).

1. undeclared: campos que la respuesta trae y el esquema del contrato no
   declara (properties.undeclared_field_exposed). Lo que no está en el
   contrato suele ser lo que nadie quiso exponer (hashes, roles, banderas).
2. mass assignment: en una operación de alta (POST, salvo el login), un
   cuerpo válido según el esquema más campos protegidos ("admin", "role"...).
   Si la API los acepta y los refleja en la respuesta (o en lo creado, si
   indica dónde con Location), es properties.mass_assignment. Si la API
   acepta el alta pero no devuelve el objeto, no se puede afirmar nada y la
   celda queda skipped: es una limitación conocida (ver docs/plataforma/api.md).

Riesgo medio: el alta crea datos en la API del usuario. Por eso exige
confirmación y lo creado se anota para borrarlo al final (si la respuesta
indica dónde, con Location).
"""

from __future__ import annotations

import json
import uuid

from ..runner import Cell, CellResult, Module, RunContext
from ._util import active, detection, evidence, fill, json_of, ok, path_params, values_for

PROTECTED = {"admin": True, "is_admin": True, "isAdmin": True, "role": "admin", "roles": ["admin"],
             "is_superuser": True, "permissions": ["*"]}
SENSITIVE_HINTS = ("password", "hash", "secret", "token", "salt", "role", "admin", "ssn", "credit", "card")


def _properties(schema: dict | None, depth: int = 0) -> dict | None:
    """Propiedades declaradas de un objeto {nombre: esquema}. None si el esquema no permite juzgar
    (sin propiedades, o con additionalProperties abierto)."""
    if not isinstance(schema, dict) or depth > 5:
        return None
    props = dict(schema.get("properties") or {})
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(key) or []:
            props |= _properties(sub, depth + 1) or {}
    if not props or schema.get("additionalProperties") not in (None, False):
        return None
    return props


def _items_schema(schema):
    if isinstance(schema, dict) and (schema.get("type") == "array" or "items" in schema):
        return schema.get("items")
    return None


def _undeclared_fields(payload, schema, prefix: str = "", depth: int = 0) -> list[str]:
    """Campos de la respuesta que el esquema no declara, con su ruta (Books[].user, admin...)."""
    if depth > 4 or not isinstance(schema, dict):
        return []
    if isinstance(payload, list):
        items = _items_schema(schema)
        found = []
        for element in payload[:20]:
            found += _undeclared_fields(element, items, prefix + "[]", depth + 1)
        return list(dict.fromkeys(found))
    if not isinstance(payload, dict):
        return []
    props = _properties(schema)
    if props is None:
        return []
    found = [f"{prefix}.{k}" if prefix else k for k in payload if k not in props]
    for key, sub in props.items():
        if key in payload:
            found += _undeclared_fields(payload[key], sub, f"{prefix}.{key}" if prefix else key, depth + 1)
    return found


def _judgeable(schema, depth: int = 0) -> bool:
    if not isinstance(schema, dict) or depth > 5:
        return False
    return _properties(schema) is not None or _judgeable(_items_schema(schema), depth + 1)


def _response_schema(op) -> dict | None:
    for status, by_type in (op.schemas.get("responses") or {}).items():
        if str(status).startswith("2"):
            for ctype, schema in (by_type or {}).items():
                if "json" in ctype and schema:
                    return schema
    return None


def _protected_echoed(payload, depth: int = 0) -> list[str]:
    """Campos protegidos que la respuesta devuelve con el valor enviado (en el objeto o un nivel dentro)."""
    if depth > 2:
        return []
    if isinstance(payload, list):
        return [k for x in payload[:20] for k in _protected_echoed(x, depth + 1)]
    if not isinstance(payload, dict):
        return []
    found = [k for k, v in payload.items() if k in PROTECTED and v == PROTECTED[k]]
    for v in payload.values():
        if isinstance(v, (dict, list)):
            found += _protected_echoed(v, depth + 1)
    return found


def _password() -> str:
    """Una contraseña que pasa las políticas habituales (longitud, mayúsculas, dígitos, símbolos)."""
    return f"Kotaro-{uuid.uuid4().hex[:12]}-Aa1!"


def _example(schema: dict | None, depth: int = 0):
    """Un valor válido mínimo según el esquema (para el alta). Las cadenas son siempre únicas: con el
    `example` del contrato, la segunda ejecución chocaría con la primera (un duplicado rechazado no dice nada)."""
    if not isinstance(schema, dict) or depth > 4:
        return "kotaro"
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        return {k: (_password() if "password" in k.lower() else _example(v, depth + 1))
                for k, v in (schema.get("properties") or {}).items()
                if k in (schema.get("required") or schema.get("properties") or {})}
    if t == "array":
        return [_example(schema.get("items"), depth + 1)]
    if t == "integer":
        return schema.get("example", 1) if isinstance(schema.get("example"), int) else 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return False
    fmt = schema.get("format")
    if fmt == "email":
        return f"kotaro-{uuid.uuid4().hex[:8]}@example.com"
    return f"kotaro-{uuid.uuid4().hex[:8]}"


class PropertiesModule(Module):
    name = "properties"
    risky = True

    def plan(self, ctx: RunContext):
        identities = active(ctx.identities) or [ctx.anonymous()]
        logins = {i.login.url for i in ctx.identities if i.login is not None}
        for op in ctx.operations:
            if op.method == "GET" and _judgeable(_response_schema(op)):
                identity = next((i for i in identities if not path_params(op.path) or values_for(ctx, op, i.id)), None)
                if identity is not None:
                    yield Cell(self.name, op, identity, {"check": "undeclared"})
            elif op.method == "POST" and not path_params(op.path) and (op.schemas.get("request") or {})                     and ctx.url(op.path) not in logins:   # el login no es un alta
                yield Cell(self.name, op, identities[0] if op.policy != "public" else ctx.anonymous(),
                           {"check": "mass_assignment"})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        if cell.data["check"] == "undeclared":
            return self._undeclared(ctx, cell)
        return self._mass_assignment(ctx, cell)

    def _undeclared(self, ctx: RunContext, cell: Cell) -> CellResult:
        op = cell.operation
        path = fill(op.path, values_for(ctx, op, cell.identity.id) or {}) if path_params(op.path) else op.path
        response = ctx.request("GET", path, cell.identity, headers={"Accept": "application/json"})
        if not ok(response):
            return CellResult("skipped", "solo campos declarados", f"respuesta {response.status}")
        extra = sorted(set(_undeclared_fields(json_of(response), _response_schema(op))))
        if not extra:
            return CellResult("pass", "solo campos declarados", "sin campos de más")
        sensitive = [k for k in extra if any(h in k.rsplit(".", 1)[-1].lower() for h in SENSITIVE_HINTS)]
        return CellResult("fail", "solo campos declarados", f"no declarados: {', '.join(extra)[:150]}",
                          [detection("properties.undeclared_field_exposed", "high" if sensitive else "medium",
                                     f"GET {op.path} devuelve campos no declarados: {', '.join(extra)[:120]}",
                                     evidence("GET", path, response,
                                              note=f"No declarados: {', '.join(extra)[:200]}"))])

    def _create(self, ctx: RunContext, cell: Cell, body: dict):
        op = cell.operation
        raw = json.dumps(body)
        response = ctx.request("POST", op.path, cell.identity, body=raw.encode(),
                               headers={"Content-Type": "application/json", "Accept": "application/json"})
        location = response.headers.get("location")
        if ok(response) and location and location.startswith("/"):
            ctx.track_created(op, location, cell.identity)
        return response, raw, location

    def _mass_assignment(self, ctx: RunContext, cell: Cell) -> CellResult:
        op = cell.operation
        schema = next(iter((op.schemas.get("request") or {}).values()), None)
        base = _example(schema)
        if not isinstance(base, dict):
            return CellResult("skipped", "campos protegidos rechazados", "el cuerpo no es un objeto")
        response, raw, location = self._create(ctx, cell, {**base, **{k: v for k, v in PROTECTED.items() if k not in base}})
        if not ok(response):
            # ¿Lo rechazó por los campos protegidos o por otra cosa? El mismo alta, limpia y con valores nuevos.
            clean, _, _ = self._create(ctx, cell, _example(schema))
            if ok(clean):
                return CellResult("pass", "campos protegidos rechazados",
                                  f"con campos protegidos: {response.status}; sin ellos: {clean.status}")
            return CellResult("skipped", "campos protegidos rechazados",
                              f"la API rechaza el alta incluso sin campos protegidos ({clean.status})")
        echoed = _protected_echoed(json_of(response))
        if not echoed and location and location.startswith("/"):
            # Si la respuesta no refleja el objeto, se lee lo creado (Location) para ver qué se guardó.
            echoed = _protected_echoed(json_of(ctx.request("GET", location, cell.identity,
                                                           headers={"Accept": "application/json"})))
        if echoed:
            return CellResult("fail", "campos protegidos rechazados", f"aceptados: {', '.join(sorted(set(echoed)))}",
                              [detection("properties.mass_assignment", "high",
                                         f"POST {op.path} acepta campos protegidos: {', '.join(sorted(set(echoed)))}",
                                         evidence("POST", op.path, response, request_body=raw))])
        shown = json.dumps(json_of(response))
        if not any(f'"{k}"' in shown for k in base):
            # La respuesta no devuelve el objeto ({"message": "ok"}): no se puede afirmar ni negar.
            return CellResult("skipped", "campos protegidos rechazados",
                              f"alta {response.status}; la respuesta no muestra lo guardado")
        return CellResult("pass", "campos protegidos rechazados", f"alta {response.status}, sin campos protegidos reflejados")
