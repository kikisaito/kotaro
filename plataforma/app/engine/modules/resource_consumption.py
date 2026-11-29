"""Consumo de recursos (OWASP API4; hindama RF-59).

- burst:      una ráfaga corta (dentro de los límites de la ejecución) a una
              operación GET; si nunca aparece un 429, no hay límite visible.
- login:      intentos fallidos contra la operación de login con un usuario
              inventado; sin 429 ni bloqueo, el login no frena la fuerza bruta.
- body:       cuerpos crecientes (64 KB y 2 MB); si el de 2 MB no se rechaza
              con 413, no hay límite de tamaño. Se detiene en cuanto aparece el límite.
- pagination: un tamaño de página enorme en los parámetros declarados.

Riesgo medio: carga la API. Todo respeta el límite de peticiones por segundo
de la ejecución y se detiene en cuanto la API responde con su límite.
"""

from __future__ import annotations

import json
import uuid

from ..runner import Cell, CellResult, Module, RunContext
from ._util import detection, evidence, json_of, ok, path_params

BURST = 40
LOGIN_ATTEMPTS = 12
PAGE_PARAMS = ("limit", "size", "per_page", "page_size", "pageSize", "count", "max", "top", "first")


def _login_op(ctx: RunContext):
    for identity in ctx.identities:
        if identity.login is not None:
            return identity.login.method, identity.login.url[len(ctx.project["base_url"].rstrip("/")):]
    for op in ctx.operations:
        if op.method == "POST" and any(w in op.path.lower() for w in ("login", "signin", "auth/token", "session")):
            return "POST", op.path
    return None


class ResourceConsumptionModule(Module):
    name = "resource_consumption"
    risky = True
    runs_last = True     # el login con fallos puede activar el límite de la API para el auditor

    def plan(self, ctx: RunContext):
        anonymous = ctx.anonymous()
        # La ráfaga va a una operación GET sin parámetros, preferentemente pública (no la de administración).
        candidates = [op for op in ctx.operations if op.method == "GET" and not path_params(op.path)]
        candidates.sort(key=lambda op: ({"public": 0, "authenticated": 1}.get(op.policy, 2), op.path))
        target = candidates[0] if candidates else None
        yield Cell(self.name, target, anonymous, {"check": "burst"})
        login = _login_op(ctx)
        if login:
            yield Cell(self.name, None, anonymous, {"check": "login", "login": login})
        post = next((op for op in ctx.operations if op.method in ("POST", "PUT") and not path_params(op.path)), None)
        if post:
            yield Cell(self.name, post, anonymous, {"check": "body"})
        for op in ctx.operations:
            names = [p.get("name") for p in op.parameters if p.get("in") == "query"]
            page = next((n for n in names if n in PAGE_PARAMS), None)
            if op.method == "GET" and page and not path_params(op.path):
                yield Cell(self.name, op, anonymous, {"check": "pagination", "param": page})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        return getattr(self, "_" + cell.data["check"])(ctx, cell)

    def _burst(self, ctx: RunContext, cell: Cell) -> CellResult:
        path = cell.operation.path if cell.operation else "/"
        started = ctx._clock()
        responses = ctx.burst("GET", path, BURST, headers={"Accept": "application/json"}, workers=8)
        seconds = max(ctx._clock() - started, 1e-3)
        limited = [i for i, r in enumerate(responses) if r.status == 429]
        if limited:
            return CellResult("pass", "429 ante una ráfaga", f"429 tras {limited[0] + 1} peticiones")
        rate = f"{BURST / seconds:.0f} por segundo"
        return CellResult("fail", "429 ante una ráfaga", f"{BURST} peticiones a {rate} sin 429",
                          [detection("resource_consumption.no_rate_limit", "medium",
                                     f"{BURST} peticiones seguidas a GET {path} ({rate}) sin ningún 429",
                                     evidence("GET", path, responses[-1],
                                              note=f"{BURST} peticiones en {seconds:.1f} s ({rate}; máximo de la "
                                                   f"ejecución: {ctx.limits.rps:g}/s). Un límite por encima de ese "
                                                   "ritmo no se observa"))])

    def _login(self, ctx: RunContext, cell: Cell) -> CellResult:
        method, path = cell.data["login"]
        user = f"kotaro-probe-{uuid.uuid4().hex[:8]}"   # un usuario inventado: no se bloquea a nadie real
        body = json.dumps({"username": user, "email": f"{user}@example.com", "password": "Incorrecta-123!"})
        last, sent = None, 0
        for _ in range(LOGIN_ATTEMPTS):
            last = ctx.request(method, path, cell.identity, body=body.encode(),
                               headers={"Content-Type": "application/json", "Accept": "application/json"})
            sent += 1
            # Algunas APIs responden 200 a un login fallido ({"status": "fail"}): solo cuenta como freno
            # un 429 (límite) o un 423 (bloqueo). El usuario es inventado: nunca entra.
            if last.status in (429, 423):
                return CellResult("pass", "freno a los intentos fallidos", f"{last.status} tras {sent} intentos")
        return CellResult("fail", "freno a los intentos fallidos", f"{sent} intentos sin freno",
                          [detection("resource_consumption.login_no_rate_limit", "high",
                                     f"El login ({method} {path}) acepta {sent} intentos fallidos sin freno",
                                     evidence(method, path, last, request_body=body))])

    def _body(self, ctx: RunContext, cell: Cell) -> CellResult:
        op = cell.operation
        for size in (64 * 1024, 2 * 1024 * 1024):
            payload = json.dumps({"kotaro": "x" * size}).encode()
            r = ctx.request(op.method, op.path, cell.identity, body=payload,
                            headers={"Content-Type": "application/json", "Accept": "application/json"})
            if r.status == 413:
                return CellResult("pass", "413 con cuerpos grandes", f"413 con {size // 1024} KB")
        return CellResult("fail", "413 con cuerpos grandes", f"2 MB sin 413 ({r.status})",
                          [detection("resource_consumption.no_body_limit", "medium",
                                     f"{op.method} {op.path} no rechaza un cuerpo de 2 MB",
                                     evidence(op.method, op.path, r, note="Cuerpo JSON de 2 MB"))])

    def _pagination(self, ctx: RunContext, cell: Cell) -> CellResult:
        op, param = cell.operation, cell.data["param"]
        path = f"{op.path}?{param}=100000"
        r = ctx.request("GET", path, cell.identity, headers={"Accept": "application/json"}, max_bytes=2 * 1024 * 1024)
        payload = json_of(r)
        items = payload if isinstance(payload, list) else next(
            (v for v in (payload or {}).values() if isinstance(v, list)), []) if isinstance(payload, dict) else []
        if ok(r) and len(items) > 1000:
            return CellResult("fail", "tamaño de página acotado", f"{len(items)} elementos",
                              [detection("resource_consumption.unbounded_pagination", "low",
                                         f"GET {op.path} devuelve {len(items)} elementos con {param}=100000",
                                         evidence("GET", path, r))])
        return CellResult("pass", "tamaño de página acotado", f"{r.status}, {len(items)} elementos")
