"""Acceso a funciones de administración: BFLA (OWASP API5; hindama RF-57).

Para cada operación con política `admin_only`, cada identidad que no es
admin (incluida la anónima) intenta ejecutarla. Si responde con éxito, es
function_access.admin_operation_allowed.

Riesgo medio (RF-46): una operación de administración puede modificar o
borrar datos, así que el módulo exige confirmar el riesgo en cada ejecución.
Si la ruta lleva un parámetro, solo se usa un recurso **de la propia
identidad**: nunca se apunta a datos de otra.
"""

from __future__ import annotations

from ..runner import Cell, CellResult, Module, RunContext
from ._util import detection, evidence, fill, generic_answer, ok, path_params, values_for


class FunctionAccessModule(Module):
    name = "function_access"
    risky = True

    def _ops(self, ctx: RunContext):
        return [op for op in ctx.operations if op.policy == "admin_only"]

    def requirements(self, ctx):
        return None if self._ops(ctx) else "no hay operaciones con política admin_only"

    def plan(self, ctx: RunContext):
        for op in self._ops(ctx):
            for identity in ctx.identities:
                if identity.role == "admin" or identity.expired:
                    continue
                values = {} if not path_params(op.path) else values_for(ctx, op, identity.id)
                if values is None:
                    continue
                yield Cell(self.name, op, identity, {"values": values})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        op = cell.operation
        path = fill(op.path, cell.data["values"])
        body = b"{}" if op.method in ("POST", "PUT", "PATCH") else None
        headers = {"Accept": "application/json", **({"Content-Type": "application/json"} if body else {})}
        response = ctx.request(op.method, path, cell.identity, headers=headers, body=body)
        if generic_answer(ctx, op.method, op.path, cell.identity, response):
            # El control va a una ruta inventada (…/kotaro-control-<azar>): no existe ningún recurso que tocar.
            return CellResult("skipped", "403 para quien no es admin",
                              "la API responde lo mismo a una ruta que no existe: el 2xx no prueba nada")
        if ok(response):
            who = "la identidad anónima" if cell.identity.anonymous else f"{cell.identity.name} (rol {cell.identity.role})"
            return CellResult("fail", "403 para quien no es admin", f"{op.method}: {response.status}",
                              [detection("function_access.admin_operation_allowed", "critical",
                                         f"{op.method} {op.path}: la ejecuta {who}",
                                         evidence(op.method, path, response, note=f"Ejecutada por {who}"))])
        return CellResult("pass", "403 para quien no es admin", f"{op.method}: {response.status}")
