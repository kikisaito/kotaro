"""OWASP ZAP como módulo del motor (fase 8; ADR-016).

ZAP corre como daemon en la red scannernet (sin salida ni DNS externo). Por
cada ejecución:

1. Toma el candado de ZAP (un escaneo a la vez: ZAP es uno solo) y abre una
   sesión nueva.
2. Pide al proxy de salida un permiso para el host verificado y configura
   ZAP para salir solo por ese proxy, con el token del permiso.
3. Si hay una identidad activa, una regla del Replacer añade su
   Authorization: el escaneo es autenticado.
4. Siembra el árbol con las operaciones GET del contrato (con valores reales
   de los recursos), corre el spider (1 min), espera el escaneo pasivo y
   lanza el activo con el ritmo de la ejecución (retardo entre peticiones,
   un hilo por host) y la duración que le queda.
5. Normaliza las alertas a `zap.alert`, una por regla, método y operación.
6. Siempre, al final: revoca el permiso, borra la regla, sesión nueva vacía
   y suelta el candado.

Riesgo alto: el escaneo activo envía cargas de ataque (inyecciones, XSS...).
"""

from __future__ import annotations

import json
from urllib.parse import urlencode, urlsplit

from ...security.safe_http import FetchError
from ..runner import Cell, CellResult, Module, RunContext, RunStop
from ._util import SEVERITY_MAP, active, fill, mask, match_operation, path_params, values_for

LOCK_KEY = 0x6B6F7A61  # "koza": candado de sesión de PostgreSQL para ZAP
SPIDER_MINUTES = 1
POLL_SECONDS = 2.0
MAX_ALERTS = 2000
RULE = "kotaro-auth"


class ZapModule(Module):
    name = "zap"
    risky = True

    def requirements(self, ctx: RunContext) -> str | None:
        if not ctx.settings.zap_api_key or not ctx.settings.proxy_control_token:
            return "ZAP no está configurado (ZAP_API_KEY y PROXY_CONTROL_TOKEN)"
        return None

    def plan(self, ctx: RunContext):
        identity = next(iter(active(ctx.identities)), None) or ctx.anonymous()
        yield Cell(self.name, None, identity, {"check": "scan"})

    # API de ZAP -----------------------------------------------------------------------------
    def _call(self, ctx: RunContext, kind: str, path: str, **params) -> dict:
        query = urlencode({"apikey": ctx.settings.zap_api_key, **{k: v for k, v in params.items() if v is not None}})
        r = ctx.internal.request("GET", f"http://{ctx.settings.zap_api}/JSON/{path}/?{query}", timeout=60)
        if r.status != 200:
            raise FetchError(f"zap_{kind}_{r.status}")
        return json.loads(r.body or b"{}")

    def view(self, ctx, path, **params):
        return self._call(ctx, "view", f"{path}", **params)

    def action(self, ctx, path, **params):
        return self._call(ctx, "action", f"{path}", **params)

    # Ejecución -----------------------------------------------------------------------------------
    def evaluate(self, ctx: RunContext, cell: Cell) -> CellResult:
        if not self._lock(ctx):
            return CellResult("skipped", "escaneo de ZAP", "ZAP está ocupado con otra ejecución")
        grant = None
        try:
            self.action(ctx, "core/action/newSession", overwrite="true")
            grant = ctx.open_grant("zap")
            host, port = ctx.settings.egress_proxy.rsplit(":", 1)
            self.action(ctx, "network/action/setHttpProxy", host=host, port=port, realm="kotaro",
                        username="kotaro", password=grant["token"])
            self.action(ctx, "network/action/setHttpProxyAuthEnabled", enabled="true")
            self.action(ctx, "network/action/setHttpProxyEnabled", enabled="true")
            if not cell.identity.anonymous:
                auth = ctx.session_headers(cell.identity).get("Authorization")
                if auth:
                    self.action(ctx, "replacer/action/addRule", description=RULE, enabled="true", matchType="REQ_HEADER",
                                matchRegex="false", matchString="Authorization", replacement=auth)
            base = ctx.project["base_url"].rstrip("/")
            seeds = self._seed(ctx, cell, base)
            self._spider(ctx, base)
            self._passive(ctx)
            stopped = self._active(ctx, base)
            alerts = self._alerts(ctx, base)
        finally:
            self._cleanup(ctx, grant)
        detections = self._normalize(ctx, alerts)
        observed = f"{len(seeds)} URLs sembradas, {len(alerts)} alertas, {len(detections)} hallazgos"
        if stopped:
            observed += "; escaneo activo cortado por el tiempo de la ejecución"
        verdict = "fail" if any(d["severity"] in ("medium", "high", "critical") for d in detections) else "pass"
        return CellResult(verdict, "sin alertas medias o mayores de ZAP", observed, detections)

    def _lock(self, ctx: RunContext) -> bool:
        for _ in range(150):   # hasta 5 minutos esperando a que termine otro escaneo
            if ctx.execute("SELECT pg_try_advisory_lock(%(k)s) AS ok", {"k": LOCK_KEY})[0]["ok"]:
                return True
            ctx.wait(POLL_SECONDS)
        return False

    def _seed(self, ctx: RunContext, cell: Cell, base: str) -> list[str]:
        urls = [base + "/"]
        for op in ctx.operations:
            if op.method != "GET":
                continue
            path = op.path
            if path_params(path):
                values = values_for(ctx, op, cell.identity.id) if not cell.identity.anonymous else None
                path = fill(path, values) if values else None
            if path:
                urls.append(base + path)
        for url in dict.fromkeys(urls):
            self.action(ctx, "core/action/accessUrl", url=url, followRedirects="false")
        return list(dict.fromkeys(urls))

    def _spider(self, ctx: RunContext, base: str) -> None:
        self.action(ctx, "spider/action/setOptionMaxDuration", Integer=str(SPIDER_MINUTES))
        self.action(ctx, "spider/action/setOptionThreadCount", Integer="1")
        scan = self.action(ctx, "spider/action/scan", url=base + "/", maxChildren="50", recurse="true",
                           subtreeOnly="true")["scan"]
        for _ in range(int(SPIDER_MINUTES * 60 / POLL_SECONDS) + 5):
            if int(self.view(ctx, "spider/view/status", scanId=scan)["status"]) >= 100:
                return
            ctx.wait(POLL_SECONDS)
        self.action(ctx, "spider/action/stop", scanId=scan)

    def _passive(self, ctx: RunContext) -> None:
        for _ in range(60):
            if int(self.view(ctx, "pscan/view/recordsToScan")["recordsToScan"]) == 0:
                return
            ctx.wait(POLL_SECONDS)

    def _active(self, ctx: RunContext, base: str) -> bool:
        seconds, _ = ctx.remaining()
        minutes = max(1, min(25, (seconds - 60) // 60))
        self.action(ctx, "ascan/action/setOptionThreadPerHost", Integer="1")
        self.action(ctx, "ascan/action/setOptionDelayInMs", Integer=str(int(1000 / ctx.limits.rps)))
        self.action(ctx, "ascan/action/setOptionMaxScanDurationInMins", Integer=str(minutes))
        self.action(ctx, "ascan/action/setOptionMaxRuleDurationInMins", Integer=str(max(1, minutes // 4)))
        scan = self.action(ctx, "ascan/action/scan", url=base + "/", recurse="true", inScopeOnly="false")["scan"]
        try:
            while int(self.view(ctx, "ascan/view/status", scanId=scan)["status"]) < 100:
                ctx.wait(POLL_SECONDS)
                if ctx.remaining()[0] < 45:   # deja margen para recoger las alertas y limpiar
                    self.action(ctx, "ascan/action/stop", scanId=scan)
                    return True
        except RunStop:
            self.action(ctx, "ascan/action/stop", scanId=scan)
            raise
        return False

    def _alerts(self, ctx: RunContext, base: str) -> list[dict]:
        alerts: list[dict] = []
        while len(alerts) < MAX_ALERTS:
            page = self.view(ctx, "core/view/alerts", baseurl=base, start=str(len(alerts)), count="500")["alerts"]
            alerts += page
            if len(page) < 500:
                break
        return alerts

    def _cleanup(self, ctx: RunContext, grant: dict | None) -> None:
        if grant is not None:
            ctx.close_grant(grant, "zap")
        for path, params in (("replacer/action/removeRule", {"description": RULE}),
                             ("network/action/setHttpProxyEnabled", {"enabled": "false"}),
                             ("core/action/newSession", {"overwrite": "true"})):
            try:
                self.action(ctx, path, **params)
            except FetchError:
                pass   # la regla puede no existir; el resto no debe impedir soltar el candado
        ctx.execute("SELECT pg_advisory_unlock(%(k)s)", {"k": LOCK_KEY})

    # Normalización -----------------------------------------------------------------------------
    def _normalize(self, ctx: RunContext, alerts: list[dict]) -> list[dict]:
        """Alertas de ZAP -> detecciones. Tolerante: una alerta malformada se descarta, no tumba las demás."""
        def txt(value, limit: int) -> str:
            return ("" if value is None else value if isinstance(value, str) else str(value))[:limit]

        seen: dict[tuple, dict] = {}
        host = urlsplit(ctx.project["base_url"]).hostname
        for a in alerts:
            if not isinstance(a, dict):
                continue
            url = a.get("url")
            if not isinstance(url, str) or len(url) > 4096:
                continue
            try:
                parts = urlsplit(url)
            except ValueError:
                continue
            if (txt(a.get("confidence"), 40)).lower() == "false positive" or parts.hostname != host:
                continue
            method = txt(a.get("method"), 10).upper() or "GET"
            op = match_operation(ctx, method, url)
            path = parts.path or "/"
            plugin = txt(a.get("pluginId"), 20)
            key = (plugin, method, op.id if op else path)
            if key in seen:
                seen[key]["evidence"]["occurrences"] += 1
                continue
            severity = SEVERITY_MAP.get(txt(a.get("risk"), 20).lower(), "info")
            name = txt(a.get("alert") or a.get("name"), 120) or f"regla {plugin}"
            seen[key] = {
                "finding_type": "zap.alert", "severity": severity, "rule": f"zap:{plugin}",
                "title": f"ZAP: {name} en {method} {op.path if op else path[:60]}"[:200],
                "operation_id": op.id if op else None,
                "evidence": {
                    "request": {"method": method, "path": path[:500], "param": txt(a.get("param"), 200)},
                    "zap": {"plugin_id": plugin, "alert": name, "risk": txt(a.get("risk"), 20),
                            "confidence": txt(a.get("confidence"), 20), "cwe": txt(a.get("cweid"), 10),
                            "wasc": txt(a.get("wascid"), 10), "attack": mask(txt(a.get("attack"), 300)),
                            "evidence": mask(txt(a.get("evidence"), 300)),
                            "description": txt(a.get("description"), 1000), "solution": txt(a.get("solution"), 1000),
                            "reference": txt(a.get("reference"), 500)},
                    "occurrences": 1},
            }
        return list(seen.values())
