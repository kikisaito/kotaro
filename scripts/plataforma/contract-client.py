"""Cliente generado del contrato y flujo completo de un usuario (criterio de la fase 12).

El cliente no conoce ninguna URL: descarga GET /openapi.json y construye una
función por operationId (ruta, método, parámetros de ruta y de query, cuerpo).
Cada respuesta debe tener un código declarado en el contrato para esa
operación. Con ese cliente, el flujo entero: cuenta, proyecto, verificación,
contrato, política, identidad, recurso, ejecución, hallazgos, aceptación,
reporte, paquete, matriz, exportación y bajas.

    python scripts/plataforma/contract-client.py [--platform URL]
(requiere el laboratorio y la plataforma en modo laboratorio, como validate-lab.py)
"""

from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CTX = ssl._create_unverified_context()  # nosec B323 - certificado autofirmado del laboratorio local


class ContractError(AssertionError):
    pass


class GeneratedClient:
    """Una función por operationId, construida solo a partir del contrato."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        with urllib.request.urlopen(f"{self.base}/openapi.json", context=CTX, timeout=30) as r:  # nosec B310
            self.spec = json.loads(r.read())
        self.ops = {op["operationId"]: (method.upper(), path, op)
                    for path, ops in self.spec["paths"].items() for method, op in ops.items()}
        self.token: str | None = None
        self.calls: list[str] = []

    def __getattr__(self, operation_id: str):
        if operation_id not in self.ops:
            raise AttributeError(f"el contrato no tiene la operación {operation_id}")
        method, template, op = self.ops[operation_id]
        names = re.findall(r"\{([^}]+)\}", template)
        query_names = {p["name"] for p in op.get("parameters", []) if p["in"] == "query"}

        def call(*args, body=None, raw: bytes | None = None, content_type="application/json", expect=None, **kw):
            path = template
            for name, value in zip(names, args):
                path = path.replace("{" + name + "}", urllib.parse.quote(str(value), safe=""))
            unknown = set(kw) - query_names
            if unknown or "{" in path:
                raise ContractError(f"{operation_id}: parámetros fuera del contrato {unknown or path}")
            query = urllib.parse.urlencode({k: v for k, v in kw.items() if v is not None})
            url = f"{self.base}{path}" + (f"?{query}" if query else "")
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            for attempt in range(8):
                req = urllib.request.Request(url, data=data, method=method)
                if data is not None:
                    req.add_header("Content-Type", content_type)
                if self.token and op.get("security") != []:
                    req.add_header("Authorization", f"Bearer {self.token}")
                try:
                    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:  # nosec B310
                        status, payload, mime = r.status, r.read(), r.headers.get_content_type()
                except urllib.error.HTTPError as e:
                    status, payload, mime = e.code, e.read(), e.headers.get_content_type()
                if status == 429 and attempt < 7:
                    time.sleep(10)
                    continue
                break
            declared = op["responses"]
            if str(status) not in declared and "default" not in declared:
                raise ContractError(f"{operation_id}: {status} no está declarado")
            if expect is not None and status != expect:
                raise ContractError(f"{operation_id}: se esperaba {expect} y llegó {status}: {payload[:300]!r}")
            self.calls.append(operation_id)
            if "json" in mime and payload:
                return json.loads(payload)
            return payload

        return call


def flow(c: GeneratedClient, vampi_direct: str) -> dict:
    name, pw = f"cli{uuid.uuid4().hex[:8]}", f"Una-Clave-Larga-{uuid.uuid4().hex[:8]}"
    c.getHealth(expect=200)
    terms = c.getTerms(expect=200)["current_version"]
    c.register(body={"username": name, "email": f"{name}@example.com", "password": pw}, expect=201)
    c.token = c.login(body={"username": name, "password": pw}, expect=200)["access_token"]
    c.acceptTerms(body={"version": terms}, expect=200)
    assert c.getMe(expect=200)["terms"]["accepted"]
    try:
        urllib.request.urlopen(f"{vampi_direct}/createdb", timeout=30).read()  # nosec B310 - VAmPI del laboratorio
        books = json.loads(urllib.request.urlopen(f"{vampi_direct}/books/v1", timeout=30).read())["Books"]  # nosec B310
        book = next(b["book_title"] for b in books if b["user"] == "name1")
        pid = c.createProject(body={"name": "Cliente del contrato", "base_url": "http://vampi-vulnerable:5000"},
                              expect=201)["id"]
        assert c.getVerification(pid, expect=200)["methods"]["lab"]["available"]
        c.checkVerification(pid, body={"method": "lab"}, expect=200)
        c.importContract(pid, raw=(ROOT / "docs/openapi-vampi.yml").read_bytes(), content_type="application/yaml",
                         expect=201)
        ops = {f"{o['method']} {o['path']}": o["id"] for o in c.listOperations(pid, expect=200)["items"]}
        c.updateOperations(pid, body={"operation_ids": [ops["GET /me"], ops["GET /users/v1/{username}"]],
                                      "policy": "authenticated"}, expect=200)
        c.updateOperation(pid, ops["GET /books/v1/{book_title}"],
                          body={"policy": "owner_only", "owner_field": "username",
                                "resource_parameters": [{"name": "book_title", "type": "books"}]}, expect=200)
        ident = c.createIdentity(pid, body={"name": "Usuario 1", "auth_type": "login",
                                            "login_operation_id": ops["POST /users/v1/login"],
                                            "credential": {"username": "name1", "password": "pass1"}}, expect=201)
        assert c.testIdentity(pid, ident["id"], expect=200)["ok"]
        c.createResource(pid, body={"identity_id": ident["id"], "resource_type": "books", "value": book}, expect=201)
        modules = [m["name"] for m in c.listRuns(pid, expect=200)["available_modules"]]
        assert {"configuration", "authentication"} <= set(modules)
        run = c.createRun(pid, body={"modules": ["configuration", "authentication"]}, expect=201)
        while run["status"] not in ("completed", "cancelled", "failed"):
            time.sleep(1)
            run = c.getRun(pid, run["number"], expect=200)
        assert run["status"] == "completed", run
        findings = c.listFindings(pid, open="true", expect=200)
        assert findings["total"] > 0
        fid = findings["items"][0]["id"]
        detail = c.getFinding(pid, fid, expect=200)
        assert detail["catalog"]["recommendation"]
        c.acceptFinding(pid, fid, body={"reason": "accepted_risk", "justification": "Aceptado por el cliente"},
                        expect=200)
        c.revertFinding(pid, fid, expect=200)
        report = c.getRunReport(pid, run["number"], format="json", expect=200)
        assert report["summary"]["detected"] == findings["total"]
        assert c.getRunReport(pid, run["number"], format="html", expect=200).startswith(b"<!doctype html>")
        assert c.createProtectionPackage(pid, run["number"], expect=201)[:2] == b"PK"
        assert c.listProtectionPackages(pid, expect=200)["items"]
        assert c.getRunMatrix(pid, run["number"], expect=200)["cells"]
        assert c.exportFindings(pid, expect=200)[:2] == b"PK"
        repeated = c.repeatRun(pid, run["number"], expect=201)
        c.cancelRun(pid, repeated["number"], expect=200)
        c.deleteProject(pid, body={"confirm_name": "Cliente del contrato"}, expect=204)
        return {"findings": findings["total"], "run": run["number"], "requests": run["progress"]["requests_sent"]}
    finally:
        c.deleteAccount(body={"current_password": pw, "confirm_username": name})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", default="https://127.0.0.1:9443")
    ap.add_argument("--vampi-direct", default="http://127.0.0.1:5000")
    args = ap.parse_args()
    c = GeneratedClient(args.platform)
    result = flow(c, args.vampi_direct)
    print(f"Cliente generado del contrato: {len(c.ops)} operaciones disponibles, {len(c.calls)} llamadas, "
          f"{len(set(c.calls))} operaciones distintas usadas. Flujo completo: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
