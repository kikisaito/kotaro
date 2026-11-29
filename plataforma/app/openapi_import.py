"""Importación y análisis de contratos OpenAPI 3.0 / 3.1 (fase 4; hindama RF-22 a RF-27, RF-35, RF-40).

El contrato es la fuente de conocimiento sobre la API: de él salen las
operaciones a probar, sus parámetros y la política sugerida. Viene del
usuario, así que se trata como entrada hostil (docs/plataforma/amenazas.md):

- Tamaño máximo de 5 MB, profundidad máxima y número máximo de nodos.
- YAML con `safe_load` y **sin anclas ni alias**: una "bomba" de alias
  (billion laughs) no puede expandirse. JSON con el parser estándar.
- Solo `$ref` internos (`#/...`). Una referencia a otro archivo o URL nunca se
  sigue: queda como aviso.
- Lo que no se puede interpretar no rompe la importación: va a `warnings`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

MAX_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 300_000
MAX_OPERATIONS = 2_000
METHODS = ("get", "put", "post", "delete", "options", "head", "patch")
POLICIES = ("public", "authenticated", "owner_only", "owner_or_admin", "admin_only")
_ADMIN_SEGMENTS = {"admin", "admins", "administration", "internal", "manage", "management", "backoffice", "staff"}
_ID_NAME = re.compile(r"^(id|uuid|[a-z0-9]+(Id|ID|_id|-id))$")
_PARAM = re.compile(r"\{([^{}/]+)\}")


class ContractError(Exception):
    """El documento no es un contrato OpenAPI 3 utilizable. `code` es estable; `detail`, para el usuario."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class ParsedOperation:
    method: str
    path: str
    normalized_path: str
    operation_id: str | None
    parameters: list[dict]
    security: list | None
    schemas: dict
    suggested_policy: str
    resource_parameters: list[dict]


@dataclass
class ParsedContract:
    openapi_version: str
    format: str
    sha256: str
    title: str | None
    servers: list[str]
    operations: list[ParsedOperation]
    warnings: list[dict] = field(default_factory=list)


# --- Lectura segura -------------------------------------------------------------------

class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader que rechaza anclas y alias (sin expansión exponencial posible)."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise ContractError("yaml_alias", "El YAML usa alias (*ancla); no se admiten por seguridad")
        event = self.peek_event()
        if getattr(event, "anchor", None):
            raise ContractError("yaml_alias", "El YAML usa anclas (&ancla); no se admiten por seguridad")
        return super().compose_node(parent, index)


def _check_shape(doc: Any) -> None:
    """Profundidad y número de nodos acotados (también para JSON)."""
    nodes = 0
    stack = [(doc, 1)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if depth > MAX_DEPTH:
            raise ContractError("too_deep", f"El documento supera la profundidad máxima ({MAX_DEPTH})")
        if nodes > MAX_NODES:
            raise ContractError("too_large", "El documento tiene demasiados elementos")
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)


def load_document(raw: bytes) -> tuple[dict, str]:
    if not raw:
        raise ContractError("empty", "El documento está vacío")
    if len(raw) > MAX_BYTES:
        raise ContractError("too_large", "El documento supera los 5 MB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ContractError("not_utf8", "El documento debe estar en UTF-8") from None
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc, fmt = json.loads(text), "json"
        except json.JSONDecodeError as exc:
            raise ContractError("invalid_json", f"JSON inválido en la línea {exc.lineno}, columna {exc.colno}") from None
        except RecursionError:
            raise ContractError("too_deep", "El documento está anidado demasiado") from None
    else:
        try:
            doc, fmt = yaml.load(text, Loader=_NoAliasLoader), "yaml"  # nosec B506 - SafeLoader sin alias
        except ContractError:
            raise
        except RecursionError:
            raise ContractError("too_deep", "El documento está anidado demasiado") from None
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            where = f" en la línea {mark.line + 1}" if mark is not None else ""
            raise ContractError("invalid_yaml", f"YAML inválido{where}") from None
    if not isinstance(doc, dict):
        raise ContractError("not_openapi", "El documento no es un objeto OpenAPI")
    _check_shape(doc)
    return doc, fmt


# --- Referencias internas ---------------------------------------------------------------

def _pointer(doc: dict, ref: str) -> Any:
    if not ref.startswith("#/"):
        raise KeyError(ref)
    node: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def _resolve(doc: dict, value: Any, warnings: list, seen: frozenset = frozenset(), depth: int = 0) -> Any:
    """Resuelve $ref internos (con ciclos y profundidad acotados). Los externos quedan como aviso."""
    if depth > 20:
        return {"x-kotaro-truncated": True}
    if isinstance(value, dict):
        ref = value.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/"):
                _warn(warnings, "external_ref", f"Referencia externa no seguida: {ref[:200]}")
                return {"x-kotaro-external-ref": ref[:200]}
            if ref in seen:
                return {"x-kotaro-cycle": ref}
            try:
                target = _pointer(doc, ref)
            except (KeyError, IndexError, ValueError, TypeError):
                _warn(warnings, "broken_ref", f"Referencia inexistente: {ref[:200]}")
                return {"x-kotaro-broken-ref": ref[:200]}
            return _resolve(doc, target, warnings, seen | {ref}, depth + 1)
        return {k: _resolve(doc, v, warnings, seen, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(doc, v, warnings, seen, depth + 1) for v in value]
    return value


def _warn(warnings: list, code: str, message: str) -> None:
    if len(warnings) < 200 and not any(w["message"] == message for w in warnings):
        warnings.append({"code": code, "message": message})


# --- Análisis ------------------------------------------------------------------------------

def normalize_path(path: str) -> str:
    """/users/{userId}/orders/{id} -> /users/{}/orders/{} (misma operación con otro nombre de parámetro)."""
    return _PARAM.sub("{}", path.rstrip("/") or "/")


def resource_parameters(path: str, parameters: list[dict]) -> list[dict]:
    """Parámetros de ruta que identifican un recurso, y de qué tipo (hindama, modelo 3.2)."""
    by_name = {p.get("name"): p for p in parameters if isinstance(p, dict) and p.get("in") == "path"}
    segments = [s for s in path.split("/") if s]
    out = []
    for i, segment in enumerate(segments):
        m = re.fullmatch(r"\{([^{}/]+)\}", segment)
        if not m:
            continue
        name = m.group(1)
        schema = (by_name.get(name) or {}).get("schema") or {}
        if not (_ID_NAME.match(name) or schema.get("format") == "uuid" or schema.get("type") == "integer"):
            continue
        previous = next((s for s in reversed(segments[:i]) if not s.startswith("{")), None)
        rtype = (previous or re.sub(r"(Id|ID|_id|-id)$", "", name)).lower()
        out.append({"name": name, "type": re.sub(r"[^a-z0-9_-]", "", rtype)[:60] or "resource"})
    return out


def suggest_policy(path: str, security: list | None, resources: list[dict]) -> str:
    """Plantilla sugerida, en este orden (hindama, modelo 3.2). Siempre la confirma el usuario."""
    if not security:  # sin seguridad declarada, ni propia ni global (o `security: []`)
        return "public"
    fixed = {s.lower() for s in path.split("/") if s and not s.startswith("{")}
    if fixed & _ADMIN_SEGMENTS:
        return "admin_only"
    last = [s for s in path.split("/") if s][-1:] or [""]
    if resources and last[0].startswith("{") and last[0][1:-1] == resources[-1]["name"]:
        return "owner_only"
    return "authenticated"


def _schemas_of(op: dict) -> dict:
    body = (op.get("requestBody") or {}).get("content") or {}
    responses = op.get("responses") or {}
    out: dict = {"request": {}, "responses": {}}
    for ctype, media in body.items() if isinstance(body, dict) else []:
        if isinstance(media, dict) and "schema" in media:
            out["request"][ctype] = media["schema"]
    for status, resp in responses.items() if isinstance(responses, dict) else []:
        content = (resp or {}).get("content") if isinstance(resp, dict) else None
        if isinstance(content, dict):
            out["responses"][str(status)] = {c: m.get("schema") for c, m in content.items() if isinstance(m, dict)}
        else:
            out["responses"][str(status)] = {}
    return out


def parse_contract(raw: bytes, base_url: str | None = None) -> ParsedContract:
    doc, fmt = load_document(raw)
    if "swagger" in doc:
        raise ContractError("unsupported_version", "Swagger 2.0 no está soportado: convierte el contrato a OpenAPI 3")
    version = doc.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.[0-9]+", version):
        raise ContractError("not_openapi", "Falta el campo 'openapi' con una versión 3.0.x o 3.1.x")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ContractError("no_paths", "El contrato no tiene 'paths'")

    warnings: list[dict] = []
    global_security = doc.get("security") if isinstance(doc.get("security"), list) else None
    servers = [s.get("url") for s in doc.get("servers") or [] if isinstance(s, dict) and isinstance(s.get("url"), str)]
    if base_url and servers and not any(base_url.rstrip("/").startswith(s.rstrip("/")) or
                                        s.rstrip("/").endswith(base_url.split("://", 1)[-1].rstrip("/"))
                                        for s in servers):
        _warn(warnings, "servers_mismatch",
              "Los servidores del contrato no coinciden con la URL base del proyecto: se usará la URL base")

    operations: list[ParsedOperation] = []
    seen: set[tuple[str, str]] = set()
    for path, item in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(item, dict):
            _warn(warnings, "invalid_path", f"Ruta ignorada: {str(path)[:200]}")
            continue
        item = _resolve(doc, item, warnings)
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            key = (method.upper(), normalize_path(path))
            if key in seen:
                _warn(warnings, "duplicate_operation", f"{key[0]} {path}: duplicada (misma ruta con otro nombre de parámetro)")
                continue
            seen.add(key)
            params = {(p.get("name"), p.get("in")): p for p in shared if isinstance(p, dict)}
            params.update({(p.get("name"), p.get("in")): p for p in op.get("parameters") or [] if isinstance(p, dict)})
            parameters = list(params.values())
            security = op["security"] if isinstance(op.get("security"), list) else global_security
            resources = resource_parameters(path, parameters)
            operations.append(ParsedOperation(
                method=key[0], path=path, normalized_path=key[1],
                operation_id=op.get("operationId") if isinstance(op.get("operationId"), str) else None,
                parameters=parameters, security=security, schemas=_schemas_of(op),
                suggested_policy=suggest_policy(path, security, resources), resource_parameters=resources,
            ))
            if len(operations) > MAX_OPERATIONS:
                raise ContractError("too_many_operations", f"El contrato supera las {MAX_OPERATIONS} operaciones")
        for extra in set(item) - set(METHODS) - {"parameters", "summary", "description", "servers"}:
            if extra == "trace":
                _warn(warnings, "trace_ignored", f"TRACE {path}: no se prueba")
    if not operations:
        raise ContractError("no_operations", "El contrato no declara ninguna operación")
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    return ParsedContract(version, fmt, hashlib.sha256(raw).hexdigest(),
                          info.get("title") if isinstance(info.get("title"), str) else None,
                          servers, operations, warnings)
