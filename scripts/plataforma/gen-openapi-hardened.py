"""Genera docs/openapi-hardened.yml: el contrato de la API endurecida (fase 11).

La API endurecida mantiene las rutas de VAmPI, pero no todas (sin /createdb,
sin "/" y con /users/v1/_debug cerrado) y cambia algunas respuestas
(paginación, rol y MFA del usuario, dueño y secreto del libro). Auditarla con
el contrato de VAmPI marcaría esas diferencias como "campos no declarados":
cada API se audita con su propio contrato.

    python scripts/plataforma/gen-openapi-hardened.py    (necesita PyYAML)
"""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SRC, DST = ROOT / "docs/openapi-vampi.yml", ROOT / "docs/openapi-hardened.yml"

S, B, I = {"type": "string"}, {"type": "boolean"}, {"type": "integer"}
USER = {"type": "object", "additionalProperties": False,
        "properties": {"username": S, "email": S, "admin": B, "role": S, "mfa_enabled": B}}
PAGE = {"page": I, "size": I, "total": I}
PAGE_PARAMS = [{"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}},
               {"name": "size", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}}]


def ok(schema: dict) -> dict:
    return {"description": "OK", "content": {"application/json": {"schema": schema}}}


def main() -> None:
    spec = yaml.safe_load(SRC.read_text(encoding="utf-8"))
    out = copy.deepcopy(spec)
    out["info"] = {"title": "kotaro · API endurecida", "version": "1.0",
                   "description": "Las rutas de VAmPI, corregidas (ver hardened/). Generado por "
                                  "scripts/plataforma/gen-openapi-hardened.py."}
    out["servers"] = [{"url": "https://localhost:8443"}]
    paths = out["paths"]
    for gone in ("/createdb", "/", "/users/v1/_debug"):
        paths.pop(gone, None)
    bearer = [{"bearerAuth": []}]
    paths["/me"]["get"]["responses"]["200"] = ok({"type": "object", "properties": {"data": USER, "status": S}})
    users = paths["/users/v1"]["get"]
    users["security"] = bearer
    users["parameters"] = PAGE_PARAMS
    users["responses"]["200"] = ok({"type": "object", "properties": {
        "users": {"type": "array", "items": {"type": "object", "properties": {"username": S}}}, **PAGE}})
    detail = paths["/users/v1/{username}"]["get"]
    detail["security"] = bearer
    detail["responses"]["200"] = ok(USER)
    books = paths["/books/v1"]["get"]
    books["security"] = bearer
    books["parameters"] = PAGE_PARAMS
    books["responses"]["200"] = ok({"type": "object", "properties": {
        "Books": {"type": "array", "items": {"type": "object", "properties": {"book_title": S, "user": S}}}, **PAGE}})
    paths["/books/v1/{book_title}"]["get"]["responses"]["200"] = ok(
        {"type": "object", "properties": {"book_title": S, "owner": S, "secret": S}})
    header = ("# Contrato de la API endurecida (generado; no editar a mano).\n"
              "# python scripts/plataforma/gen-openapi-hardened.py\n")
    # Sin anclas ni alias: el importador de Kotaro los rechaza (y con razón).
    dumper = type("NoAliases", (yaml.SafeDumper,), {"ignore_aliases": lambda self, data: True})
    DST.write_text(header + yaml.dump(out, Dumper=dumper, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"{DST.relative_to(ROOT)}: {sum(len(v) for v in paths.values())} operaciones")


if __name__ == "__main__":
    main()
