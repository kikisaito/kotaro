"""Nuclei como módulo del motor (fase 8; ADR-016).

El runner de Nuclei vive en la red scannernet (sin salida ni DNS externo) y
fija lo que importa para la seguridad: solo plantillas HTTP, sin dos, fuzz,
intrusive ni fuerza bruta, sin interactsh y sin actualizaciones. El worker:

1. Pide al proxy de salida un permiso para el host verificado.
2. Lanza el escaneo en el runner con el token del permiso, el ritmo de la
   ejecución (-rate-limit) y la duración que le queda.
3. Mientras espera, sigue comprobando la cancelación y los límites: si hay
   que parar, **revoca el permiso** y Nuclei se queda sin salida al instante.
4. Normaliza cada coincidencia a `nuclei.template_match`.

Riesgo medio: plantillas de detección, que envían peticiones pero no
cargas destructivas.
"""

from __future__ import annotations

import json
import threading

from ...security.safe_http import FetchError
from ..runner import Cell, CellResult, Module, RunContext
from ._util import SEVERITY_MAP, mask, match_operation

POLL_SECONDS = 1.0


class NucleiModule(Module):
    name = "nuclei"
    risky = True

    def requirements(self, ctx: RunContext) -> str | None:
        if not ctx.settings.nuclei_token or not ctx.settings.proxy_control_token:
            return "Nuclei no está configurado (NUCLEI_RUNNER_TOKEN y PROXY_CONTROL_TOKEN)"
        return None

    def plan(self, ctx: RunContext):
        yield Cell(self.name, None, ctx.anonymous(), {"check": "scan"})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        grant = ctx.open_grant("nuclei")
        seconds, _ = ctx.remaining()
        body = json.dumps({"target": ctx.project["base_url"], "proxy_token": grant["token"],
                           "rate_limit": max(1, int(ctx.limits.rps)), "timeout_seconds": max(10, min(1800, seconds - 30)),
                           "severity": ["info", "low", "medium", "high", "critical"]}).encode()
        outcome: dict = {}

        def call() -> None:
            try:
                outcome["response"] = ctx.internal.request(
                    "POST", f"http://{ctx.settings.nuclei_runner}/scan", body=body,
                    headers={"Authorization": f"Bearer {ctx.settings.nuclei_token}", "Content-Type": "application/json"},
                    timeout=seconds + 30)
            except FetchError as exc:
                outcome["error"] = exc

        thread = threading.Thread(target=call, name="nuclei-scan", daemon=True)
        thread.start()
        summary = {}
        try:
            while thread.is_alive():
                ctx.wait(POLL_SECONDS)
                thread.join(0.01)
        finally:
            summary = ctx.close_grant(grant, "nuclei")   # si hubo que parar, corta la salida de Nuclei
            thread.join(5)
        if "error" in outcome:
            raise outcome["error"]
        response = outcome.get("response")
        if response is None or response.status != 200:
            raise FetchError(f"nuclei_runner_{response.status if response else 'no_response'}")
        result = json.loads(response.body)
        detections = self._normalize(ctx, result.get("findings", []))
        observed = f"{len(result.get('findings', []))} coincidencias, {len(detections)} hallazgos, " \
                   f"{summary.get('connections', 0)} conexiones"
        if result.get("timed_out"):
            observed += "; cortado por el tiempo de la ejecución"
        verdict = "fail" if any(d["severity"] in ("medium", "high", "critical") for d in detections) else "pass"
        return CellResult(verdict, "sin coincidencias medias o mayores de Nuclei", observed, detections)

    def _normalize(self, ctx: RunContext, findings: list[dict]) -> list[dict]:
        seen: dict[tuple, dict] = {}
        for f in findings:
            matched = str(f.get("matched_at") or "")
            op = match_operation(ctx, "GET", matched) if matched.startswith("http") else None
            key = (f.get("template_id"), f.get("matcher_name"), op.id if op else matched)
            if key in seen:
                continue
            severity = SEVERITY_MAP.get(str(f.get("severity") or "").lower(), "info")
            seen[key] = {
                "finding_type": "nuclei.template_match", "severity": severity, "rule": f"nuclei:{f.get('template_id')}",
                "title": f"Nuclei: {f.get('name') or f.get('template_id')}"[:200],
                "operation_id": op.id if op else None,
                "evidence": {
                    "request": {"method": "GET", "path": matched[:500]},
                    "nuclei": {"template_id": f.get("template_id"), "matcher": f.get("matcher_name"),
                               "tags": f.get("tags"), "extracted": [mask(str(x))[:200] for x in (f.get("extracted") or [])],
                               "description": (f.get("description") or "")[:1000],
                               "reference": f.get("reference"), "classification": f.get("classification")}},
            }
        return list(seen.values())

