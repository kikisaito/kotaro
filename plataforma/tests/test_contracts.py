"""Fase 4: importación del contrato OpenAPI, operaciones y política."""

from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml
from sqlalchemy import text

from app import create_app
from app.config import Config
from app.openapi_import import (ContractError, normalize_path, parse_contract, resource_parameters,
                                suggest_policy)

from .conftest import Api

VAMPI = (Path(__file__).parent / "fixtures" / "vampi-openapi.yml").read_bytes()
VAMPI_OPERATIONS = {
    ("GET", "/createdb"), ("GET", "/"), ("GET", "/users/v1"), ("GET", "/users/v1/_debug"),
    ("POST", "/users/v1/register"), ("POST", "/users/v1/login"), ("GET", "/me"),
    ("GET", "/users/v1/{}"), ("DELETE", "/users/v1/{}"), ("PUT", "/users/v1/{}/email"),
    ("PUT", "/users/v1/{}/password"), ("GET", "/books/v1"), ("POST", "/books/v1"), ("GET", "/books/v1/{}"),
}


def _spec(paths: dict, **extra) -> bytes:
    return json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths, **extra}).encode()


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    if code:
        assert r.get_json()["code"] == code, r.get_json()
    return r.get_json()


# --- El analizador -----------------------------------------------------------------------------

class TestParser:
    def test_vampi_is_fully_recognized(self):
        # Criterio de aceptación de la fase 4: el 100 % de las operaciones de VAmPI.
        parsed = parse_contract(VAMPI, "http://vampi-vulnerable:5000")
        assert {(o.method, o.normalized_path) for o in parsed.operations} == VAMPI_OPERATIONS
        assert parsed.format == "yaml" and parsed.openapi_version == "3.0.1"
        assert next(o for o in parsed.operations if o.path == "/createdb").suggested_policy == "public"

    @pytest.mark.parametrize("path, expected", [
        ("/users/{userId}/orders/{id}", "/users/{}/orders/{}"), ("/a/", "/a"), ("/", "/"),
    ])
    def test_normalize_path(self, path, expected):
        assert normalize_path(path) == expected

    def test_resource_parameters(self):
        params = [{"name": "ref", "in": "path", "schema": {"type": "integer"}},
                  {"name": "slug", "in": "path", "schema": {"type": "string"}}]
        assert resource_parameters("/orders/{orderId}", []) == [{"name": "orderId", "type": "orders"}]
        assert resource_parameters("/{tenantId}", []) == [{"name": "tenantId", "type": "tenant"}]
        assert resource_parameters("/invoices/{ref}/lines/{slug}", params) == [{"name": "ref", "type": "invoices"}]

    @pytest.mark.parametrize("path, security, expected", [
        ("/health", None, "public"),
        ("/health", [], "public"),
        ("/admin/users", [{"bearer": []}], "admin_only"),
        ("/orders/{id}", [{"bearer": []}], "owner_only"),
        ("/orders", [{"bearer": []}], "authenticated"),
        ("/me", [{"bearer": []}], "authenticated"),
    ])
    def test_suggested_policy(self, path, security, expected):
        assert suggest_policy(path, security, resource_parameters(path, [])) == expected

    def test_global_security_applies_and_can_be_overridden(self):
        parsed = parse_contract(_spec({"/a": {"get": {"responses": {}}}, "/b": {"get": {"security": [], "responses": {}}}},
                                      security=[{"bearer": []}]))
        policies = {o.path: o.suggested_policy for o in parsed.operations}
        assert policies == {"/a": "authenticated", "/b": "public"}

    def test_internal_refs_are_resolved_and_external_ones_never_followed(self):
        parsed = parse_contract(_spec(
            {"/x/{id}": {"parameters": [{"$ref": "#/components/parameters/Id"}],
                         "get": {"responses": {"200": {"$ref": "https://evil.example.com/r.json"}}}}},
            components={"parameters": {"Id": {"name": "id", "in": "path", "required": True}}}))
        op = parsed.operations[0]
        assert op.parameters == [{"name": "id", "in": "path", "required": True}]
        assert [w["code"] for w in parsed.warnings] == ["external_ref"]

    def test_reference_cycles_terminate(self):
        parsed = parse_contract(_spec({"/x": {"get": {"responses": {"200": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Node"}}}}}}}},
            components={"schemas": {"Node": {"properties": {"next": {"$ref": "#/components/schemas/Node"}}}}}))
        assert "x-kotaro-cycle" in json.dumps(parsed.operations[0].schemas)

    @pytest.mark.parametrize("raw, code", [
        (b"", "empty"),
        (b'{"openapi": "3.0.0", ', "invalid_json"),
        (b"openapi: [3.0\n", "invalid_yaml"),
        (b'{"swagger": "2.0", "paths": {}}', "unsupported_version"),
        (b'{"openapi": "4.0.0", "paths": {}}', "not_openapi"),
        (b'["no", "es", "un", "objeto"]', "not_openapi"),
        (b'{"openapi": "3.1.0"}', "no_paths"),
        (b'{"openapi": "3.1.0", "paths": {}}', "no_operations"),
        (b"\xff\xfe\x00", "not_utf8"),
    ])
    def test_invalid_documents(self, raw, code):
        with pytest.raises(ContractError) as exc:
            parse_contract(raw)
        assert exc.value.code == code

    def test_yaml_alias_bomb_is_rejected(self):
        bomb = b"openapi: 3.0.0\na: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\n" \
               b"c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\npaths: {}\n"
        with pytest.raises(ContractError) as exc:
            parse_contract(bomb)
        assert exc.value.code == "yaml_alias"

    def test_yaml_tags_cannot_execute_code(self):
        with pytest.raises(ContractError):
            parse_contract(b"openapi: 3.0.0\nx: !!python/object/apply:os.system ['id']\npaths: {}\n")

    def test_too_deep_and_too_many_nodes(self):
        deep = '{"openapi": "3.0.0", "paths": {}, "x": ' + "[" * 100 + "]" * 100 + "}"
        with pytest.raises(ContractError, match="profundidad"):
            parse_contract(deep.encode())
        wide = '{"openapi": "3.0.0", "paths": {}, "x": [' + ",".join(["0"] * 300_001) + "]}"
        with pytest.raises(ContractError) as exc:
            parse_contract(wide.encode())
        assert exc.value.code == "too_large"

    def test_servers_mismatch_is_a_warning(self):
        parsed = parse_contract(_spec({"/a": {"get": {"responses": {}}}}, servers=[{"url": "https://otra.example.com"}]),
                                "https://api.example.com")
        assert [w["code"] for w in parsed.warnings] == ["servers_mismatch"]


# --- La API ------------------------------------------------------------------------------------------

@pytest.fixture
def project(api, make_account):
    user = make_account()
    token = api.token(user)
    pid = api.post("/projects", {"name": "VAmPI", "base_url": "https://vampi.example.com"}, token=token).get_json()["id"]
    return user, token, pid


def _upload(api, token, pid, raw, content_type="application/yaml"):
    return api.request("POST", f"/projects/{pid}/contracts", data=raw, content_type=content_type, token=token)


class TestImport:
    def test_import_vampi(self, api, project, owner_engine):
        user, token, pid = project
        r = _upload(api, token, pid, VAMPI)
        assert r.status_code == 201
        body = r.get_json()
        assert (body["number"], body["operations"], body["format"]) == (1, 14, "yaml")
        assert len(body["diff"]["added"]) == 14 and not body["diff"]["removed"]
        ops = api.get(f"/projects/{pid}/operations", token=token).get_json()
        assert ops["summary"] == {"total": 14, "confirmed": 0, "pending": 14}  # nada se usa sin confirmar
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM platform.security_events WHERE event_type = 'contract_imported' "
                                  "AND project_id = :p"), {"p": pid}).scalar_one() == 1

    def test_reimport_diff_and_retired_operations(self, api, project):
        user, token, pid = project
        _upload(api, token, pid, VAMPI)
        doc = yaml.safe_load(VAMPI)
        del doc["paths"]["/createdb"]
        doc["paths"]["/books/v1/{book_title}"]["delete"] = {"responses": {"204": {"description": "ok"}},
                                                            "security": [{"bearerAuth": []}]}
        doc["paths"]["/me"]["get"]["summary"] = "cambió solo el texto"  # no cambia parámetros ni esquemas
        r = _upload(api, token, pid, json.dumps(doc).encode(), "application/json")
        body = r.get_json()
        assert body["number"] == 2 and body["diff"] == {
            "added": ["DELETE /books/v1/{book_title}"], "removed": ["GET /createdb"], "modified": []}
        active = api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]
        everything = api.get(f"/projects/{pid}/operations?include_retired=1", token=token).get_json()["items"]
        assert len(active) == 14 and len(everything) == 15
        assert [o["path"] for o in everything if o["retired"]] == ["/createdb"]
        versions = api.get(f"/projects/{pid}/contracts", token=token).get_json()["items"]
        assert [v["number"] for v in versions] == [2, 1]
        detail = api.get(f"/projects/{pid}/contracts/2", token=token).get_json()
        assert detail["diff"]["removed"] == ["GET /createdb"]

    def test_original_document_is_kept(self, api, project):
        user, token, pid = project
        _upload(api, token, pid, VAMPI)
        r = api.get(f"/projects/{pid}/contracts/1/document", token=token)
        assert r.status_code == 200 and r.data == VAMPI and "attachment" in r.headers["Content-Disposition"]

    def test_invalid_contract_explains_why(self, api, project):
        user, token, pid = project
        body = _problem(_upload(api, token, pid, b'{"swagger": "2.0", "paths": {}}', "application/json"), 422,
                        "invalid_contract")
        assert body["reason"] == "unsupported_version" and "Swagger" in body["title"]

    def test_wrong_media_type_and_size(self, api, project):
        user, token, pid = project
        _problem(_upload(api, token, pid, VAMPI, "text/plain"), 415)
        _problem(_upload(api, token, pid, b"x" * (6 * 1024 * 1024), "application/json"), 413)

    def test_foreign_project(self, api, project, make_account):
        user, token, pid = project
        other = api.token(make_account())
        _problem(_upload(api, other, pid, VAMPI), 404)
        _problem(api.get(f"/projects/{pid}/operations", token=other), 404)


class TestImportUrl:
    def test_private_url_is_blocked(self, api, project, owner_engine):
        user, token, pid = project
        r = api.post(f"/projects/{pid}/contracts/import-url", {"url": "http://169.254.169.254/openapi.json"},
                     token=token)
        assert _problem(r, 422, "destination_not_allowed")["reason"] == "private_address"
        with owner_engine.connect() as c:
            assert c.execute(text("SELECT detail FROM platform.security_events WHERE event_type = 'destination_blocked' "
                                  "AND project_id = :p"), {"p": pid}).scalar_one()["during"] == "contract_import"

    def test_import_from_a_lab_url(self, config, make_account):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Length", str(len(VAMPI)))
                self.end_headers()
                self.wfile.write(VAMPI)

        httpd = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        authority = f"127.0.0.1:{httpd.server_address[1]}"
        app = create_app(Config(**{**config.__dict__, "lab_mode": True, "lab_targets": ("vampi-vulnerable:5000", authority)}))
        try:
            api = Api(app.test_client())
            token = api.token(make_account())
            pid = api.post("/projects", {"name": "lab", "base_url": "http://vampi-vulnerable:5000"},
                           token=token).get_json()["id"]
            r = api.post(f"/projects/{pid}/contracts/import-url", {"url": f"http://{authority}/openapi.yml"}, token=token)
            assert r.status_code == 201 and r.get_json()["operations"] == 14 and r.get_json()["source"] == "url"
        finally:
            httpd.shutdown()
            httpd.server_close()
            app.extensions["kotaro.engine"].dispose()


class TestPolicy:
    def _ops(self, api, token, pid):
        return {(o["method"], o["path"]): o for o in api.get(f"/projects/{pid}/operations", token=token).get_json()["items"]}

    def test_owner_templates_need_the_owner_field(self, api, project):
        user, token, pid = project
        _upload(api, token, pid, VAMPI)
        op = self._ops(api, token, pid)[("GET", "/books/v1/{book_title}")]
        url = f"/projects/{pid}/operations/{op['id']}"
        _problem(api.patch(url, {"policy": "owner_only"}, token=token), 422, "owner_field_required")
        r = api.patch(url, {"policy": "owner_only", "owner_field": "owner"}, token=token)
        assert r.get_json()["confirmed"] is True and r.get_json()["owner_field"] == "owner"
        r = api.patch(url, {"policy": "authenticated"}, token=token)
        assert r.get_json()["owner_field"] is None  # un dato viejo no queda colgado
        r = api.patch(url, {"policy": None}, token=token)
        assert r.get_json()["confirmed"] is False

    def test_bulk_policy(self, api, project):
        user, token, pid = project
        _upload(api, token, pid, VAMPI)
        ids = [o["id"] for k, o in self._ops(api, token, pid).items() if k[1].startswith("/users/")]
        r = api.patch(f"/projects/{pid}/operations", {"operation_ids": ids, "policy": "authenticated"}, token=token)
        assert r.get_json() == {"updated": len(ids)}
        assert api.get(f"/projects/{pid}/operations", token=token).get_json()["summary"]["confirmed"] == len(ids)
        _problem(api.patch(f"/projects/{pid}/operations", {"operation_ids": [str(uuid.uuid4())], "policy": "public"},
                           token=token), 404)

    def test_edited_resource_parameters_survive_a_reimport(self, api, project):
        user, token, pid = project
        _upload(api, token, pid, VAMPI)
        op = self._ops(api, token, pid)[("GET", "/books/v1/{book_title}")]
        api.patch(f"/projects/{pid}/operations/{op['id']}",
                  {"resource_parameters": [{"name": "book_title", "type": "books"}]}, token=token)
        _upload(api, token, pid, VAMPI)
        again = self._ops(api, token, pid)[("GET", "/books/v1/{book_title}")]
        assert again["resource_parameters"] == [{"name": "book_title", "type": "books"}]
