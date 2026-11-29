"""Acceso a objetos ajenos: BOLA (OWASP API1; hindama RF-56).

Para cada operación GET cuya política exige propiedad (owner_only,
owner_or_admin) y cuya ruta lleva un parámetro de recurso:

1. El dueño B pide su propio recurso: debe responder con éxito. Si no, la
   celda no es concluyente (skipped): sin línea base no se puede afirmar nada.
2. Otra identidad A pide ese mismo recurso. Si responde con éxito, es BOLA
   (object_access.foreign_resource_read), salvo que A sea admin y la política
   sea owner_or_admin.

Solo lectura (GET). Requiere al menos dos identidades activas y recursos de
cada una (RF-56).
"""

from __future__ import annotations

from ..runner import Cell, CellResult, Module, RunContext
from ._util import active, detection, evidence, fill, generic_answer, ok, path_params, resource_values


class ObjectAccessModule(Module):
    name = "object_access"
    risky = False

    def _ops(self, ctx: RunContext):
        return [op for op in ctx.operations if op.method == "GET" and op.policy in ("owner_only", "owner_or_admin")
                and path_params(op.path) and op.resource_parameters]

    def requirements(self, ctx):
        if len(active(ctx.identities)) < 2:
            return "hacen falta al menos dos identidades activas"
        if not self._ops(ctx):
            return "no hay operaciones GET con política de propiedad y parámetro de recurso"
        return None

    def plan(self, ctx: RunContext):
        identities = active(ctx.identities)
        for op in self._ops(ctx):
            rp = op.resource_parameters[-1]
            for attacker in identities:
                foreign = resource_values(ctx, rp["type"], exclude_identity=attacker.id)
                owner_value = next(((v, o) for v, o in foreign if any(i.id == o for i in identities)), None)
                if owner_value is None:
                    continue
                value, owner_id = owner_value
                owner = next(i for i in identities if i.id == owner_id)
                yield Cell(self.name, op, attacker, {"param": rp["name"], "value": value, "owner": owner})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        op = cell.operation
        path = fill(op.path, {**{p: cell.data["value"] for p in path_params(op.path)}})
        owner = cell.data["owner"]
        baseline = ctx.request("GET", path, owner, headers={"Accept": "application/json"})
        if not ok(baseline):
            return CellResult("skipped", "el dueño accede a su recurso", f"el dueño recibe {baseline.status}")
        attempt = ctx.request("GET", path, cell.identity, headers={"Accept": "application/json"})
        allowed_admin = op.policy == "owner_or_admin" and cell.identity.role == "admin"
        if ok(attempt) and not allowed_admin and generic_answer(ctx, "GET", op.path, cell.identity, attempt):
            return CellResult("skipped", "403 o 404 para un recurso ajeno",
                              "la API responde lo mismo a un recurso que no existe: el 2xx no prueba nada")
        if ok(attempt) and not allowed_admin:
            note = f"{cell.identity.name} lee un recurso de {owner.name} ({cell.data['param']}={cell.data['value']})"
            return CellResult("fail", "403 o 404 para un recurso ajeno", f"recurso ajeno: {attempt.status}",
                              [detection("object_access.foreign_resource_read", "high",
                                         f"GET {op.path}: una identidad lee un recurso de otra",
                                         evidence("GET", path, attempt, note=note))])
        return CellResult("pass", "403 o 404 para un recurso ajeno", f"recurso ajeno: {attempt.status}")
