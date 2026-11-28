"""Inyección SQL (CWE-89; hindama RF-60).

Solo técnicas que no modifican datos, y solo en operaciones GET:

- error_based:   una comilla en el parámetro provoca un error de base de
                 datos (500 o firmas de SQLite, PostgreSQL, MySQL, Oracle…).
- boolean_based: `' OR '1'='1` y `' AND '1'='2` producen respuestas
                 distintas entre sí, y la verdadera difiere de un valor
                 inexistente: el valor forma parte de la consulta.

Se prueban los parámetros de ruta y de query declarados en el contrato.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import quote

from ..runner import Cell, CellResult, Module, RunContext
from ._util import active, detection, evidence, fill, ok, path_params, values_for

SQL_ERRORS = re.compile(
    r"sqlite3?\.|SQLite|unrecognized token|near \".*\": syntax error|SQL syntax|mysql_fetch|MySQLSyntaxError|"
    r"psycopg|PG::SyntaxError|SQLSTATE\[|unterminated quoted string|ORA-\d{5}|Microsoft OLE DB|ODBC SQL|"
    r"SQLException|syntax error at or near", re.I)


class SqlInjectionModule(Module):
    name = "sql_injection"
    risky = True

    def plan(self, ctx: RunContext):
        identities = active(ctx.identities) or [ctx.anonymous()]
        for op in ctx.operations:
            if op.method != "GET":
                continue
            names = [(p.get("name"), p.get("in")) for p in op.parameters if p.get("in") in ("path", "query")]
            identity = identities[0] if op.policy != "public" else ctx.anonymous()
            for name, where in names:
                if where == "path" and name not in path_params(op.path):
                    continue
                yield Cell(self.name, op, identity, {"param": name, "in": where})

    def _url(self, ctx, op, cell, value: str) -> str | None:
        name, where = cell.data["param"], cell.data["in"]
        values = values_for(ctx, op, cell.identity.id) or {}
        values = {p: values.get(p, "kotaro") for p in path_params(op.path)}
        if where == "path":
            values[name] = value
            return fill(op.path, values)
        base = fill(op.path, values)
        return f"{base}?{quote(name)}={quote(value)}" if base else None

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        op, param = cell.operation, cell.data["param"]
        get = lambda v: ctx.request("GET", self._url(ctx, op, cell, v), cell.identity,  # noqa: E731
                                    headers={"Accept": "application/json"})
        neutral = f"kotaro{uuid.uuid4().hex[:6]}"
        baseline = get(neutral)
        quoted = get(neutral + "'")
        error = SQL_ERRORS.search(quoted.text(16 * 1024))
        if error or (quoted.status >= 500 and baseline.status < 500):
            hint = error.group(0)[:60] if error else f"{quoted.status} con una comilla, {baseline.status} sin ella"
            return CellResult("fail", "el valor no altera la consulta", f"{param}: {hint}",
                              [detection("sql_injection.error_based", "critical",
                                         f"GET {op.path}: una comilla en '{param}' provoca un error de base de datos",
                                         evidence("GET", self._url(ctx, op, cell, neutral + "'"), quoted,
                                                  note=f"Parámetro {param}: {hint}"))])
        true_r = get(neutral + "' OR '1'='1")
        false_r = get(neutral + "' AND '1'='2")
        differs = (true_r.status, len(true_r.body)) != (false_r.status, len(false_r.body))
        if differs and ok(true_r) and (true_r.status, len(true_r.body)) != (baseline.status, len(baseline.body)):
            return CellResult("fail", "el valor no altera la consulta", f"{param}: respuestas booleanas distintas",
                              [detection("sql_injection.boolean_based", "high",
                                         f"GET {op.path}: '{param}' cambia la respuesta con condiciones booleanas",
                                         evidence("GET", self._url(ctx, op, cell, neutral + "' OR '1'='1"), true_r,
                                                  note=f"Verdadera: {true_r.status}/{len(true_r.body)} B; "
                                                       f"falsa: {false_r.status}/{len(false_r.body)} B"))])
        return CellResult("pass", "el valor no altera la consulta", f"{param}: sin indicios")
