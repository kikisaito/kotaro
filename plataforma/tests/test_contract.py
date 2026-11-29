"""Fase 12: el contrato (app/openapi.yaml) y la implementación coinciden.

1. Las rutas de Flask y las del contrato son exactamente las mismas.
2. El archivo publicado está al día con su generador (app/openapi_spec.py).
3. Un flujo completo llama a TODAS las operaciones y valida cada respuesta
   JSON real contra el esquema que el contrato declara para su código.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from app.engine.modules import MODULES
from app.openapi_spec import build_spec, dump_yaml

from .conftest import Api, totp_now
from .test_runs import SPEC, Probe, _execute, _reset_fake, _empty_queue, fake, lab_app, project, settings, worker_conn  # noqa: F401

CONTRACT = Path(__file__).resolve().parent.parent / "app" / "openapi.yaml"
SPEC_DOC = build_spec()
# El contrato entero como recurso: los $ref "#/components/schemas/X" se resuelven dentro de él.
REGISTRY = Registry().with_resource("urn:kotaro", Resource.from_contents(SPEC_DOC, default_specification=DRAFT202012))


def _templates():
    out = []
    for path, ops in SPEC_DOC["paths"].items():
        pattern = "^" + re.sub(r"\{[^}]+\}", "[^/]+", path) + "$"
        for method, op in ops.items():
            out.append((method.upper(), re.compile(pattern), path, op))
    # lo más específico primero (/findings/export antes que /findings/{finding_id})
    return sorted(out, key=lambda t: (t[2].count("{"), -len(t[2])))


TEMPLATES = _templates()


def _schema_for(op, status):
    resp = op["responses"].get(str(status)) or op["responses"]["default"]
    return resp.get("content") or {}


class CheckedApi(Api):
    """Api que valida cada respuesta contra el contrato y anota qué operaciones se probaron."""

    seen: set[str] = set()

    def request(self, method, path, json=None, token=None, headers=None, ip=None, **kw):
        r = super().request(method, path, json=json, token=token, headers=headers, ip=ip, **kw)
        bare = path.split("?", 1)[0]
        match = next(((p, op) for m, rx, p, op in TEMPLATES if m == method.upper() and rx.match(bare)), None)
        assert match, f"{method} {bare} no está en el contrato"
        _, op = match
        declared = op["responses"]
        assert str(r.status_code) in declared or "default" in declared, (op["operationId"], r.status_code)
        content = _schema_for(op, r.status_code)
        if r.status_code != 204:
            mime = r.mimetype
            assert mime in content, f"{op['operationId']} {r.status_code}: {mime} no declarado ({list(content)})"
            schema = content[mime]["schema"]
            if "json" in mime and "$ref" in schema:
                validator = Draft202012Validator({"$ref": "urn:kotaro" + schema["$ref"]}, registry=REGISTRY)
                errors = sorted(validator.iter_errors(r.get_json()), key=lambda e: list(e.absolute_path))
                assert not errors, f"{op['operationId']} {r.status_code}: " + "; ".join(
                    f"{'/'.join(map(str, e.absolute_path))}: {e.message[:160]}" for e in errors[:5])
        CheckedApi.seen.add(op["operationId"])
        return r


def test_routes_match_the_contract(app):
    implemented = set()
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static":
            continue
        path = re.sub(r"<(?:[a-z]+:)?([a-z_]+)>", r"{\1}", rule.rule)
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            implemented.add((method.lower(), path))
    declared = {(m, p) for p, ops in SPEC_DOC["paths"].items() for m in ops}
    assert implemented - declared == set(), "rutas sin contrato"
    assert declared - implemented == set(), "contrato sin implementación"
    ids = [op["operationId"] for ops in SPEC_DOC["paths"].values() for op in ops.values()]
    assert len(ids) == len(set(ids))


def test_published_contract_is_up_to_date():
    assert CONTRACT.read_text(encoding="utf-8") == dump_yaml(), \
        "app/openapi.yaml está desactualizado: python -m app.openapi_spec > app/openapi.yaml"
    doc = yaml.safe_load(CONTRACT.read_text(encoding="utf-8"))
    assert doc["openapi"] == "3.1.0"
    for name, schema in doc["components"]["schemas"].items():
        Draft202012Validator.check_schema(schema)


def test_contract_is_served(client):
    r = client.get("/openapi.yaml")
    assert r.status_code == 200 and r.mimetype == "application/yaml" and r.get_data(as_text=True) == CONTRACT.read_text(
        encoding="utf-8")


def test_every_operation_conforms(lab_app, fake, make_account, worker_conn, settings, monkeypatch):
    """El flujo completo de un usuario y de un admin, operación por operación, validando el contrato."""
    from app.security.ratelimit import limiter
    with lab_app.app_context():
        limiter.reset()
    CheckedApi.seen = set()
    api = CheckedApi(lab_app.test_client())
    monkeypatch.setitem(MODULES, "authentication", Probe(create=True))

    # Sistema y cuentas
    api.get("/health"); api.get("/health/ready"); api.get("/openapi.yaml"); api.get("/terms")  # noqa: E702
    assert api.get("/openapi.json").get_json()["openapi"] == "3.1.0"
    name = "c" + __import__("uuid").uuid4().hex[:10]
    password = "Una-Clave-Larga-12345"
    assert api.post("/auth/register", {"username": name, "email": f"{name}@example.com", "password": password}).status_code == 201
    assert api.post("/auth/login", {"username": name, "password": "mala-clave-123456"}).status_code == 401
    tokens = api.post("/auth/login", {"username": name, "password": password}).get_json()
    tokens = api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]}).get_json()
    token = tokens["access_token"]
    me = api.get("/me", token=token).get_json()
    api.post("/me/terms", {"version": me["terms"]["current_version"]}, token=token)
    api.patch("/me", {"email": f"{name}+2@example.com"}, token=token)
    api.post("/mfa/setup", token=token)
    api.post("/mfa/activate", {"code": "000000"}, token=token)
    api.post("/mfa/disable", {"code": "000000", "current_password": password}, token=token)

    # Proyecto, verificación y contrato
    pid = api.post("/projects", {"name": "Contrato", "base_url": f"http://{fake}"}, token=token).get_json()["id"]
    api.post("/projects", {"name": "x", "base_url": "http://10.0.0.1"}, token=token)            # 422
    api.get("/projects", token=token); api.get(f"/projects/{pid}", token=token)  # noqa: E702
    api.get(f"/projects/{pid}/verification", token=token)
    api.post(f"/projects/{pid}/verification/check", {"method": "lab"}, token=token)
    api.patch(f"/projects/{pid}", {"description": "desde el contrato"}, token=token)
    api.request("POST", f"/projects/{pid}/contracts", data=SPEC, content_type="application/json", token=token)
    api.post(f"/projects/{pid}/contracts/import-url", {"url": "http://10.0.0.1/openapi.json"}, token=token)  # 422
    api.get(f"/projects/{pid}/contracts", token=token)
    api.get(f"/projects/{pid}/contracts/1", token=token)
    api.get(f"/projects/{pid}/contracts/1/document", token=token)
    ops = {(o["method"], o["path"]): o["id"] for o in
           api.get(f"/projects/{pid}/operations?include_retired=true", token=token).get_json()["items"]}
    api.patch(f"/projects/{pid}/operations", {"operation_ids": list(ops.values()), "policy": "authenticated"}, token=token)
    api.patch(f"/projects/{pid}/operations/{ops[('POST', '/login')]}", {"policy": "public"}, token=token)

    # Identidades y recursos
    ident = api.post(f"/projects/{pid}/identities", {
        "name": "Ana", "auth_type": "login", "login_operation_id": ops[("POST", "/login")],
        "credential": {"username": "ana", "password": "una-clave-larga-123"}}, token=token).get_json()
    api.get(f"/projects/{pid}/identities", token=token)
    api.patch(f"/projects/{pid}/identities/{ident['id']}", {"name": "Ana B"}, token=token)
    api.post(f"/projects/{pid}/identities/{ident['id']}/test", token=token)
    res = api.post(f"/projects/{pid}/resources", {"identity_id": ident["id"], "resource_type": "items", "value": "7"},
                   token=token).get_json()
    api.get(f"/projects/{pid}/resources?identity_id={ident['id']}", token=token)
    api.patch(f"/projects/{pid}/resources/{res['id']}", {"value": "8"}, token=token)
    api.post(f"/projects/{pid}/resources/discover", token=token)
    api.delete(f"/projects/{pid}/resources/{res['id']}", token=token)

    # Ejecuciones
    api.post(f"/projects/{pid}/runs", {"modules": ["authentication"]}, token=token)
    api.post(f"/projects/{pid}/runs", {"modules": ["authentication"]}, token=token)          # 409 run_active
    api.post(f"/projects/{pid}/runs/1/cancel", token=token)
    api.post(f"/projects/{pid}/runs/1/repeat", token=token)
    _execute(worker_conn, settings, MODULES)
    api.get(f"/projects/{pid}/runs", token=token)
    api.get(f"/projects/{pid}/runs/2", token=token)
    api.get(f"/projects/{pid}/runs/2/events", token=token)
    api.get(f"/projects/{pid}/runs/2/matrix", token=token)

    # Hallazgos y reportes (Probe no detecta: se agrega uno con el módulo de configuración real)
    monkeypatch.setitem(MODULES, "configuration", MODULES["configuration"])
    api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)
    _execute(worker_conn, settings, MODULES)
    findings = api.get(f"/projects/{pid}/findings?open=true&limit=5", token=token).get_json()["items"]
    fid = findings[0]["id"]
    api.get(f"/projects/{pid}/findings/{fid}", token=token)
    api.post(f"/projects/{pid}/findings/{fid}/accept", {"reason": "accepted_risk",
                                                        "justification": "Riesgo asumido para la prueba"}, token=token)
    api.post(f"/projects/{pid}/findings/{fid}/revert", token=token)
    api.get(f"/projects/{pid}/findings/export?severity=low", token=token)
    for fmt in ("json", "html", "xlsx"):
        api.get(f"/projects/{pid}/runs/3/report?format={fmt}", token=token)
    api.post(f"/projects/{pid}/runs/3/protection-package", token=token)
    api.get(f"/projects/{pid}/protection-packages", token=token)

    # Administración
    admin = make_account(role="admin")
    admin_token = api.token(admin)
    api.get("/admin/stats?days=7", token=admin_token)
    api.get("/admin/audit-log?limit=5", token=admin_token)
    api.get("/admin/stats", token=token)                                                    # 403 para un analista

    # Bajas
    api.delete(f"/projects/{pid}/identities/{ident['id']}", token=token)
    api.delete(f"/projects/{pid}", {"confirm_name": "Contrato"}, token=token)
    r = api.put("/me/password", {"current_password": password, "password": "Otra-Clave-Larga-67890"}, token=token)
    assert r.status_code == 204, r.get_json()
    with lab_app.app_context():
        limiter.reset()                       # el flujo ya hizo varios logins desde la misma IP
    token = api.post("/auth/login", {"username": name, "password": "Otra-Clave-Larga-67890"}).get_json()
    api.post("/auth/logout", {"refresh_token": token["refresh_token"]})
    api.delete("/me", {"current_password": "Otra-Clave-Larga-67890", "confirm_username": name},
               token=token["access_token"])

    declared = {op["operationId"] for ops in SPEC_DOC["paths"].values() for op in ops.values()}
    assert declared - CheckedApi.seen == set(), f"sin probar: {sorted(declared - CheckedApi.seen)}"
    assert totp_now  # (importado para los flujos de MFA de otras pruebas)
