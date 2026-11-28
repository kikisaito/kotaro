"""Módulo de configuración (OWASP API8; hindama RF-55).

Fase 6 (piloto): cabeceras de seguridad y banner del servidor, con una sola
petición a la URL base como la identidad anónima. La fase 7 lo amplía con
CORS, errores verbosos y TLS.

Cada detección usa un código del catálogo (platform.finding_types), que trae
la recomendación de hardening y la mitigación del paquete de protección.
"""

from __future__ import annotations

import re

from ..runner import Cell, CellResult, Module, RunContext

_VERSIONED = re.compile(r"\d+\.\d+")


class ConfigurationModule(Module):
    name = "configuration"
    risky = False

    def plan(self, ctx: RunContext):
        anonymous = next(i for i in ctx.identities if i.anonymous)
        yield Cell(self.name, None, anonymous, {"check": "headers"})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        response = ctx.request("GET", "/", cell.identity, headers={"Accept": "application/json"})
        h = response.headers
        https = ctx.project["base_url"].startswith("https://")
        missing = []
        if https and "strict-transport-security" not in h:
            missing.append(("hsts", "configuration.missing_header.hsts", "medium"))
        if h.get("x-content-type-options", "").lower() != "nosniff":
            missing.append(("nosniff", "configuration.missing_header.content_type_options", "low"))
        if "content-security-policy" not in h:
            missing.append(("csp", "configuration.missing_header.csp", "low"))
        csp = h.get("content-security-policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            missing.append(("frame", "configuration.missing_header.frame_options", "low"))
        detections = [{"finding_type": code, "severity": sev, "title": f"Falta la cabecera {label}",
                       "evidence": {"request": "GET /", "status": response.status}} for label, code, sev in missing]
        banner = " ".join(v for k, v in h.items() if k in ("server", "x-powered-by"))
        if _VERSIONED.search(banner):
            detections.append({"finding_type": "configuration.server_banner", "severity": "info",
                               "title": "El servidor anuncia su software y versión",
                               "evidence": {"request": "GET /", "banner": banner[:120]}})
        observed = "faltan: " + ", ".join(m[0] for m in missing) if missing else "cabeceras presentes"
        if _VERSIONED.search(banner):
            observed += f"; banner con versión"
        return CellResult("fail" if detections else "pass", "cabeceras de seguridad sin versión del servidor",
                          observed, detections)
