"""Módulo de configuración (OWASP API8; hindama RF-55).

Cuatro comprobaciones, como la identidad anónima y sin escribir nada:
- headers: cabeceras de seguridad y banner del servidor con versión.
- cors:    ¿refleja un origen ajeno y además permite credenciales?
- errors:  una ruta inexistente y un JSON roto, ¿devuelven trazas, SQL o rutas internas?
- tls:     ¿la API se sirve por HTTP en claro?
"""

from __future__ import annotations

import re
import uuid

from ..runner import Cell, CellResult, Module, RunContext
from ._util import detection, evidence

_VERSIONED = re.compile(r"\d+\.\d+")
EVIL_ORIGIN = "https://kotaro-origen-ajeno.example"
# Firmas de errores que exponen detalles internos (trazas, SQL, rutas, frameworks en modo debug).
_VERBOSE = re.compile(
    r"Traceback \(most recent call last\)|File \"/[^\"]+\.py\", line \d+|at [\w.$]+\([\w]+\.java:\d+\)|"
    r"SQLSTATE|sqlite3\.|psycopg|SQL syntax|ORA-\d{5}|Werkzeug Debugger|Whitelabel Error Page|"
    r"System\.[\w.]+Exception|stack trace|/usr/(local/)?lib/python", re.I)


class ConfigurationModule(Module):
    name = "configuration"
    risky = False

    def plan(self, ctx: RunContext):
        anonymous = ctx.anonymous()
        for check in ("headers", "cors", "errors", "tls"):
            yield Cell(self.name, None, anonymous, {"check": check})

    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        return getattr(self, "_" + cell.data["check"])(ctx, cell)

    def _headers(self, ctx: RunContext, cell: Cell) -> CellResult:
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
        if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
            missing.append(("frame", "configuration.missing_header.frame_options", "low"))
        detections = [detection(code, sev, f"Falta la cabecera {label}", evidence("GET", "/", response))
                      for label, code, sev in missing]
        banner = " ".join(v for k, v in h.items() if k in ("server", "x-powered-by"))
        if _VERSIONED.search(banner):
            detections.append(detection("configuration.server_banner", "info", "El servidor anuncia su software y versión",
                                        evidence("GET", "/", response)))
        observed = ("faltan: " + ", ".join(m[0] for m in missing)) if missing else "cabeceras presentes"
        if _VERSIONED.search(banner):
            observed += "; banner con versión"
        return CellResult("fail" if detections else "pass", "cabeceras de seguridad, sin versión del servidor",
                          observed, detections)

    def _cors(self, ctx: RunContext, cell: Cell) -> CellResult:
        headers = {"Origin": EVIL_ORIGIN, "Accept": "application/json"}
        response = ctx.request("GET", "/", cell.identity, headers=headers)
        acao = response.headers.get("access-control-allow-origin", "")
        creds = response.headers.get("access-control-allow-credentials", "").lower() == "true"
        if (acao == EVIL_ORIGIN or acao == "*") and creds:
            return CellResult("fail", "sin CORS para orígenes ajenos", f"ACAO={acao[:60]} con credenciales",
                              [detection("configuration.cors_permissive", "high",
                                         "CORS acepta cualquier origen con credenciales",
                                         evidence("GET", "/", response, request_headers=headers))])
        return CellResult("pass", "sin CORS para orígenes ajenos", f"ACAO={acao[:60] or '-'}")

    def _errors(self, ctx: RunContext, cell: Cell) -> CellResult:
        probes = [("GET", f"/kotaro-no-existe-{uuid.uuid4().hex[:8]}", None),
                  ("POST", "/", b'{"kotaro": ')]
        for method, path, body in probes:
            headers = {"Accept": "application/json", "Content-Type": "application/json"}
            response = ctx.request(method, path, cell.identity, headers=headers, body=body)
            match = _VERBOSE.search(response.text(16 * 1024))
            if match:
                return CellResult("fail", "errores genéricos", f"{method} {path[:40]}: {match.group(0)[:60]}",
                                  [detection("configuration.verbose_errors", "medium",
                                             "Los errores exponen detalles internos",
                                             evidence(method, path, response,
                                                      request_body=body.decode() if body else None))])
        return CellResult("pass", "errores genéricos", "sin trazas ni detalles internos")

    def _tls(self, ctx: RunContext, cell: Cell) -> CellResult:
        if ctx.project["base_url"].startswith("http://"):
            return CellResult("fail", "solo HTTPS", "la API se sirve por HTTP",
                              [detection("configuration.no_tls", "high", "La API acepta tráfico sin cifrar",
                                         {"note": f"URL base: {ctx.project['base_url'][:200]}"})])
        return CellResult("pass", "solo HTTPS", "HTTPS")
