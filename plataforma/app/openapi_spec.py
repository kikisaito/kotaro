"""Contrato OpenAPI 3.1 de la plataforma (fase 12), generado y comprobado.

- Los **cuerpos de entrada** salen de los mismos modelos Pydantic con los que
  la API valida (schemas.py): no pueden desincronizarse.
- Las **respuestas** se declaran aquí una vez. tests/test_contract.py valida
  las respuestas reales contra ellas en un flujo completo y comprueba que las
  rutas de Flask y las del contrato son exactamente las mismas.
- El archivo app/openapi.yaml se genera con
      python -m app.openapi_spec > app/openapi.yaml
  y una prueba falla si quedó desactualizado. La API lo sirve en GET /openapi.yaml.

Convenciones para el cliente: los errores son application/problem+json con un
`code` estable; las respuestas son cerradas (additionalProperties: false) pero
el cliente debe ignorar campos que no conozca y tratar un valor nuevo de un
enum como genérico (lección de hindama, D2).
"""

from __future__ import annotations

from typing import Any

from pydantic.json_schema import models_json_schema

from . import __version__, schemas as sch

REF = "#/components/schemas/{model}"
S: dict = {"type": "string"}
I: dict = {"type": "integer"}
N: dict = {"type": "number"}
B: dict = {"type": "boolean"}
U: dict = {"type": "string", "format": "uuid"}
DT: dict = {"type": "string", "format": "date-time"}
ANY: dict = {}
SEVERITY = {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]}
FINDING_STATUS = {"type": "string", "enum": ["new", "persistent", "regression", "resolved", "accepted"]}
RUN_STATUS = {"type": "string", "enum": ["queued", "running", "completed", "cancelled", "failed"]}


def null(schema: dict) -> dict:
    return {"anyOf": [schema, {"type": "null"}]}


def arr(items: dict) -> dict:
    return {"type": "array", "items": items}


def obj(props: dict, required: list[str] | None = None, *, extra: bool = False) -> dict:
    return {"type": "object", "properties": props, "required": list(props) if required is None else required,
            "additionalProperties": extra}


def ref(name: str) -> dict:
    return {"$ref": REF.format(model=name)}


FINDING_PROPS: dict = {
        "id": U, "module": S, "finding_type": S, "rule": null(S), "severity": SEVERITY, "title": S,
        "status": FINDING_STATUS, "operation": null(obj({"id": U, "method": S, "path": S})),
        "identity": obj({"id": U, "name": S, "role": S}), "first_run": I, "last_run": I, "occurrences": I,
        "detected_at": DT, "resolved_at": null(DT), "resolution_reason": null(S),
        "dismissal": null(obj({"reason": S, "justification": S})), "owasp": S, "cwe": null(S)}


# --- Respuestas --------------------------------------------------------------------------------

OPEN_FINDINGS = obj({s: I for s in ("critical", "high", "medium", "low", "info", "total")})
RESPONSES: dict[str, dict] = {
    "Problem": obj({"type": S, "title": S, "status": I, "code": S, "request_id": null(S)},
                   ["type", "title", "status", "code"], extra=True),
    "Health": obj({"status": S, "version": S, "lab_mode": B}),
    "Ready": obj({"status": S}),
    "Terms": obj({"current_version": S}),
    "Message": obj({"status": S, "message": S}),
    "MfaSetup": obj({"secret": S, "otpauth_uri": S, "message": S}),
    "Project": obj({
        "id": U, "name": S, "description": null(S), "base_url": S, "host": S, "is_lab": B,
        "verification": obj({"status": {"type": "string", "enum": ["pending", "verified"]}, "method": null(S),
                             "verified_at": null(DT)}),
        "created_at": DT, "updated_at": DT,
        "summary": obj({"open_findings": OPEN_FINDINGS,
                        "last_run": null(obj({"number": I, "status": RUN_STATUS, "created_at": DT,
                                              "finished_at": null(DT)})),
                        "concluded": B})}),
    "ProjectList": obj({"items": arr(ref("Project"))}),
    "VerificationInstructions": obj({
        "status": S, "method": null(S), "verified_at": null(DT), "code": S,
        "methods": obj({"file": obj({"url": S, "content": S}), "dns": obj({"name": S, "type": S, "value": S}),
                        "lab": obj({"available": B})})}),
    "ContractDiff": obj({"added": arr(S), "removed": arr(S), "modified": arr(S)}),
    "ContractImport": obj({"number": I, "source": S, "source_url": null(S), "format": S, "openapi_version": S,
                           "title": null(S), "sha256": S, "operations": I, "warnings": arr(ANY),
                           "diff": ref("ContractDiff")}),
    "ContractVersion": obj({"number": I, "source": S, "source_url": null(S), "format": S, "openapi_version": S,
                            "sha256": S, "created_at": DT, "operations": I, "warnings": I}),
    "ContractVersionList": obj({"items": arr(ref("ContractVersion"))}),
    "ContractVersionDetail": obj({"number": I, "source": S, "source_url": null(S), "format": S,
                                  "openapi_version": S, "sha256": S, "created_at": DT, "operations": I,
                                  "warnings": arr(ANY), "diff": ref("ContractDiff")}),
    "Operation": obj({
        "id": U, "method": S, "path": S, "normalized_path": S, "operation_id": null(S),
        "suggested_policy": null(S), "policy": null(S), "confirmed": B, "owner_field": null(S),
        "resource_parameters": arr(obj({"name": S, "type": S})), "retired": B, "declares_security": B,
        "parameters": arr(obj({"name": null(S), "in": null(S), "required": B}))}),
    "OperationList": obj({"items": arr(ref("Operation")),
                          "summary": obj({"total": I, "confirmed": I, "pending": I})}),
    "BulkUpdate": obj({"updated": I}),
    "Identity": obj({
        "id": U, "name": S, "role": S, "role_label": null(S), "auth_type": S, "anonymous": B,
        "credential_suffix": null(S), "field_name": null(S), "login_operation_id": null(U),
        "status": S, "resources": I, "last_tested_at": null(DT), "last_test_status_code": null(I)}),
    "IdentityList": obj({"items": arr(ref("Identity"))}),
    "IdentityTest": obj({"ok": B, "status_code": null(I), "reason": null(S), "operation": S}),
    "Resource": obj({"id": U, "identity_id": U, "identity_name": null(S), "resource_type": S, "value": S,
                     "source": S}),
    "ResourceList": obj({"items": arr(ref("Resource"))}),
    "Discovery": obj({"created": I, "ambiguous": arr(ANY), "ambiguous_total": I, "requests": I, "errors": arr(ANY)}),
    "RunProgress": obj({"requests_sent": I, "current_module": null(S), "cells_planned": I, "cells_evaluated": I,
                        "percent": I}),
    "Run": obj({"number": I, "status": RUN_STATUS, "end_reason": null(S), "config": obj({}, [], extra=True),
                "created_at": DT, "started_at": null(DT), "finished_at": null(DT), "cancel_requested": B,
                "progress": ref("RunProgress"), "repeat_of": null(I)}),
    "RunDetail": obj({"number": I, "status": RUN_STATUS, "end_reason": null(S), "config": obj({}, [], extra=True),
                      "created_at": DT, "started_at": null(DT), "finished_at": null(DT), "cancel_requested": B,
                      "progress": ref("RunProgress"), "repeat_of": null(I),
                      "created_resources": obj({"pending": I, "deleted": I, "failed": I,
                                                "failed_items": arr(obj({"location": S, "last_error": null(S),
                                                                         "operation": S}))})}),
    "RunList": obj({"items": arr(ref("Run")), "available_modules": arr(obj({"name": S, "risky": B}))}),
    "Finding": obj(FINDING_PROPS),
    "FindingList": obj({"items": arr(ref("Finding")), "total": I, "limit": I, "offset": I}),
    "FindingDetail": obj({
        **FINDING_PROPS,
        "catalog": obj({"title": S, "recommendation": S, "references": ANY, "gateway_mitigation": null(S)}),
        "occurrences_detail": arr(obj({"run": I, "severity": SEVERITY, "explanation": null(S), "evidence": ANY,
                                       "detected_at": DT})),
        "events": arr(obj({"from": null(S), "to": S, "reason": S, "run": null(I), "by_user": B,
                           "justification": null(S), "at": DT}))}),
    "Matrix": obj({"run": I, "status": RUN_STATUS, "identities": arr(obj({"id": U, "name": S, "role": S})),
                   "operations": arr(obj({"id": U, "method": S, "path": S})),
                   "cells": arr(obj({"operation_id": null(U), "identity_id": U, "module": S, "variant": null(S),
                                     "verdict": {"type": "string", "enum": ["pass", "fail", "skipped", "error"]},
                                     "expected": null(S), "observed": null(S)})),
                   "totals": obj({"pass": I, "fail": I, "skipped": I, "error": I})}),
    "Report": obj({
        "generated_at": DT,
        "project": obj({"id": U, "name": S, "base_url": S, "is_lab": B}),
        "run": obj({"number": I, "status": RUN_STATUS, "end_reason": null(S), "modules": arr(S),
                    "limits": obj({}, [], extra=True), "started_at": null(DT), "finished_at": null(DT),
                    "requests_sent": I}),
        "summary": obj({"detected": I, "by_severity": obj({s: I for s in SEVERITY["enum"]}), "new": I,
                        "resolved_in_this_run": I, "gateway_mitigable": I, "code_fixes": I,
                        "coverage": obj({"pass": I, "fail": I, "skipped": I, "error": I})}),
        "findings": arr(obj({"id": U, "module": S, "finding_type": S, "rule": null(S), "severity": SEVERITY,
                             "title": S, "status": FINDING_STATUS, "accepted": null(S), "operation": null(S),
                             "identity": S, "owasp": S, "cwe": null(S), "category": S, "recommendation": S,
                             "gateway_mitigation": null(S), "new_in_this_run": B, "evidence": ANY})),
        "resolved": arr(obj({"id": U, "title": S, "severity": SEVERITY, "finding_type": S, "reason": S}))}),
    "PackageList": obj({"items": arr(obj({"id": U, "run": I, "mitigations": arr(S), "findings": I,
                                          "template_version": S, "sha256": S, "created_at": DT}))}),
    "AdminStats": obj({
        "days": I, "since": {"type": "string", "format": "date"},
        "totals": obj({m: I for m in ("new_users", "deleted_accounts", "projects_created", "runs_started",
                                      "runs_cancelled", "runs_failed")}),
        "daily": arr(obj({"date": {"type": "string", "format": "date"}}, ["date"], extra=True)),
        "findings": arr(obj({"module": S, "owasp": S, "severity": SEVERITY, "detected": I, "resolved": I,
                             "avg_days_to_resolve": null(N), "regressions": I})),
        "findings_by_week": arr(obj({"week": {"type": "string", "format": "date"}, "detected": I}))}),
    "AuditLog": obj({"items": arr(obj({"id": I, "created_at": DT, "event_type": S, "user_id": null(U),
                                       "project_id": null(U), "ip_block": null(S), "path": null(S),
                                       "detail": obj({}, [], extra=True)})),
                     "next_before_id": null(I)}),
}

INPUT_MODELS = [sch.RegisterIn, sch.LoginIn, sch.RefreshIn, sch.EmailIn, sch.PasswordChangeIn, sch.TermsIn,
                sch.DeleteAccountIn, sch.MfaCodeIn, sch.MfaDisableIn, sch.ProjectIn, sch.ProjectPatch,
                sch.ProjectDeleteIn, sch.VerificationCheckIn, sch.ContractUrlIn, sch.OperationPatch,
                sch.OperationsBulkIn, sch.IdentityIn, sch.IdentityPatch, sch.IdentityTestIn, sch.ResourceIn,
                sch.ResourcePatch, sch.DiscoverIn, sch.RunIn, sch.FindingAcceptIn]
OUTPUT_MODELS = [sch.UserOut, sch.TokensOut]

# --- Operaciones ---------------------------------------------------------------------------------
# (método, ruta, operationId, etiqueta, acceso, cuerpo, {estado: respuesta}, parámetros de query, resumen)
# acceso: "public", "user" o "admin". respuesta: nombre de esquema, None (sin cuerpo) o (tipo MIME,).

PID = "/projects/{project_id}"
RUN = PID + "/runs/{number}"
Q = lambda name, schema, desc="": {"name": name, "in": "query", "required": False, "schema": schema,  # noqa: E731
                                   **({"description": desc} if desc else {})}
FINDING_FILTERS = [Q("status", S, "Lista separada por comas de estados"), Q("severity", S, "Lista separada por comas"),
                   Q("open", {"type": "string", "enum": ["true", "false"]}), Q("module", S),
                   Q("operation_id", U), Q("identity_id", U)]
XLSX = ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",)

OPERATIONS: list[tuple] = [
    ("get", "/health", "getHealth", "sistema", "public", None, {200: "Health"}, [], "Sonda de vida"),
    ("get", "/health/ready", "getReady", "sistema", "public", None, {200: "Ready", 503: "Problem"}, [],
     "La base de datos responde"),
    ("get", "/openapi.yaml", "getContract", "sistema", "public", None, {200: ("application/yaml",)}, [],
     "Este contrato"),
    ("get", "/openapi.json", "getContractJson", "sistema", "public", None, {200: ("application/json",)}, [],
     "Este contrato, en JSON"),
    ("get", "/terms", "getTerms", "cuentas", "public", None, {200: "Terms"}, [], "Versión vigente de los términos"),
    ("post", "/auth/register", "register", "cuentas", "public", "RegisterIn", {201: "UserOut", 409: "Problem"}, [],
     "Crear cuenta"),
    ("post", "/auth/login", "login", "cuentas", "public", "LoginIn", {200: "TokensOut", 401: "Problem"}, [],
     "Iniciar sesión (con TOTP si el MFA está activo)"),
    ("post", "/auth/refresh", "refreshTokens", "cuentas", "public", "RefreshIn", {200: "TokensOut", 401: "Problem"},
     [], "Rotar el refresh token"),
    ("post", "/auth/logout", "logout", "cuentas", "public", "RefreshIn", {204: None}, [], "Cerrar la sesión"),
    ("get", "/me", "getMe", "cuentas", "user", None, {200: "UserOut"}, [], "Mi perfil"),
    ("patch", "/me", "updateMe", "cuentas", "user", "EmailIn", {200: "UserOut", 409: "Problem"}, [],
     "Cambiar el correo"),
    ("put", "/me/password", "changePassword", "cuentas", "user", "PasswordChangeIn", {204: None, 401: "Problem"}, [],
     "Cambiar la contraseña (corta todas las sesiones)"),
    ("post", "/me/terms", "acceptTerms", "cuentas", "user", "TermsIn", {200: "UserOut"}, [], "Aceptar los términos"),
    ("delete", "/me", "deleteAccount", "cuentas", "user", "DeleteAccountIn", {204: None, 409: "Problem"}, [],
     "Dar de baja la cuenta y todos sus proyectos"),
    ("post", "/mfa/setup", "setupMfa", "cuentas", "user", None, {200: "MfaSetup"}, [], "Generar el secreto TOTP"),
    ("post", "/mfa/activate", "activateMfa", "cuentas", "user", "MfaCodeIn", {200: "Message"}, [], "Activar el MFA"),
    ("post", "/mfa/disable", "disableMfa", "cuentas", "user", "MfaDisableIn", {200: "Message", 403: "Problem"}, [],
     "Desactivar el MFA"),
    ("get", "/projects", "listProjects", "proyectos", "user", None, {200: "ProjectList"}, [], "Mis proyectos"),
    ("post", "/projects", "createProject", "proyectos", "user", "ProjectIn", {201: "Project", 422: "Problem"}, [],
     "Crear un proyecto"),
    ("get", PID, "getProject", "proyectos", "user", None, {200: "Project", 404: "Problem"}, [], "Un proyecto"),
    ("patch", PID, "updateProject", "proyectos", "user", "ProjectPatch", {200: "Project"}, [],
     "Editar (cambiar la URL reinicia la verificación)"),
    ("delete", PID, "deleteProject", "proyectos", "user", "ProjectDeleteIn", {204: None, 409: "Problem"}, [],
     "Borrar el proyecto y todo su contenido"),
    ("get", PID + "/verification", "getVerification", "proyectos", "user", None, {200: "VerificationInstructions"},
     [], "Instrucciones de verificación"),
    ("post", PID + "/verification/check", "checkVerification", "proyectos", "user", "VerificationCheckIn",
     {200: "Project", 422: "Problem"}, [], "Comprobar la propiedad"),
    ("post", PID + "/contracts", "importContract", "contrato", "user",
     ("application/yaml", "application/json"), {201: "ContractImport", 422: "Problem"}, [], "Subir un contrato"),
    ("post", PID + "/contracts/import-url", "importContractFromUrl", "contrato", "user", "ContractUrlIn",
     {201: "ContractImport", 422: "Problem"}, [], "Descargar el contrato de una URL"),
    ("get", PID + "/contracts", "listContracts", "contrato", "user", None, {200: "ContractVersionList"}, [],
     "Versiones del contrato"),
    ("get", PID + "/contracts/{number}", "getContractVersion", "contrato", "user", None,
     {200: "ContractVersionDetail"}, [], "Una versión con sus diferencias"),
    ("get", PID + "/contracts/{number}/document", "getContractDocument", "contrato", "user", None,
     {200: ("application/yaml", "application/json")}, [], "El documento original"),
    ("get", PID + "/operations", "listOperations", "contrato", "user", None, {200: "OperationList"},
     [Q("include_retired", {"type": "string", "enum": ["true", "false", "1", "0"]})], "Operaciones y su política"),
    ("patch", PID + "/operations", "updateOperations", "contrato", "user", "OperationsBulkIn", {200: "BulkUpdate"},
     [], "Confirmar la política de varias"),
    ("patch", PID + "/operations/{operation_id}", "updateOperation", "contrato", "user", "OperationPatch",
     {200: "Operation", 422: "Problem"}, [], "Política y parámetros de recurso de una"),
    ("get", PID + "/identities", "listIdentities", "identidades", "user", None, {200: "IdentityList"}, [],
     "Identidades de prueba"),
    ("post", PID + "/identities", "createIdentity", "identidades", "user", "IdentityIn", {201: "Identity"}, [],
     "Crear (la credencial se cifra y nunca se devuelve)"),
    ("patch", PID + "/identities/{identity_id}", "updateIdentity", "identidades", "user", "IdentityPatch",
     {200: "Identity"}, [], "Editar"),
    ("delete", PID + "/identities/{identity_id}", "deleteIdentity", "identidades", "user", None,
     {204: None, 409: "Problem"}, [], "Baja lógica (sus hallazgos abiertos se resuelven)"),
    ("post", PID + "/identities/{identity_id}/test", "testIdentity", "identidades", "user", "IdentityTestIn",
     {200: "IdentityTest"}, [], "Probar la credencial"),
    ("get", PID + "/resources", "listResources", "identidades", "user", None, {200: "ResourceList"},
     [Q("identity_id", U)], "Recursos de cada identidad"),
    ("post", PID + "/resources", "createResource", "identidades", "user", "ResourceIn", {201: "Resource"}, [],
     "Agregar un recurso"),
    ("patch", PID + "/resources/{resource_id}", "updateResource", "identidades", "user", "ResourcePatch",
     {200: "Resource"}, [], "Editar un recurso"),
    ("delete", PID + "/resources/{resource_id}", "deleteResource", "identidades", "user", None, {204: None}, [],
     "Borrar un recurso"),
    ("post", PID + "/resources/discover", "discoverResources", "identidades", "user", "DiscoverIn",
     {200: "Discovery"}, [], "Descubrir recursos de cada identidad"),
    ("post", PID + "/runs", "createRun", "ejecuciones", "user", "RunIn", {201: "Run", 409: "Problem", 422: "Problem"},
     [], "Encolar una ejecución"),
    ("get", PID + "/runs", "listRuns", "ejecuciones", "user", None, {200: "RunList"}, [], "Historial y módulos"),
    ("get", RUN, "getRun", "ejecuciones", "user", None, {200: "RunDetail", 404: "Problem"}, [],
     "Una ejecución, su progreso y lo que no se pudo borrar"),
    ("get", RUN + "/events", "streamRunEvents", "ejecuciones", "user", None,
     {200: ("text/event-stream",), 429: "Problem"}, [],
     "Progreso en vivo (SSE: progress, end, reconnect). Máximo 2 por usuario y 4 en total: 429 too_many_streams"),
    ("post", RUN + "/cancel", "cancelRun", "ejecuciones", "user", None, {200: "Run", 409: "Problem"}, [],
     "Cancelar"),
    ("post", RUN + "/repeat", "repeatRun", "ejecuciones", "user", None, {201: "Run", 409: "Problem"}, [],
     "Repetir con la misma configuración"),
    ("get", RUN + "/matrix", "getRunMatrix", "hallazgos", "user", None, {200: "Matrix"}, [],
     "Matriz identidad × operación"),
    ("get", PID + "/findings", "listFindings", "hallazgos", "user", None, {200: "FindingList", 422: "Problem"},
     FINDING_FILTERS + [Q("limit", {"type": "integer", "minimum": 1, "maximum": 200}),
                        Q("offset", {"type": "integer", "minimum": 0})], "Hallazgos, del más grave al menos"),
    ("get", PID + "/findings/export", "exportFindings", "hallazgos", "user", None, {200: XLSX, 422: "Problem"},
     FINDING_FILTERS, "Los mismos filtros en Excel (máx. 5 000)"),
    ("get", PID + "/findings/{finding_id}", "getFinding", "hallazgos", "user", None, {200: "FindingDetail"}, [],
     "Detalle con recomendación, ocurrencias y eventos"),
    ("post", PID + "/findings/{finding_id}/accept", "acceptFinding", "hallazgos", "user", "FindingAcceptIn",
     {200: "FindingDetail", 409: "Problem"}, [], "Aceptar el riesgo o marcar falso positivo"),
    ("post", PID + "/findings/{finding_id}/revert", "revertFinding", "hallazgos", "user", None,
     {200: "FindingDetail", 409: "Problem"}, [], "Deshacer la aceptación"),
    ("get", RUN + "/report", "getRunReport", "reportes", "user", None,
     {200: (("application/json", "Report"), "text/html") + XLSX, 409: "Problem", 422: "Problem"},
     [Q("format", {"type": "string", "enum": ["json", "html", "xlsx"], "default": "json"})],
     "Reporte (JSON, HTML imprimible o Excel)"),
    ("post", RUN + "/protection-package", "createProtectionPackage", "reportes", "user", None,
     {201: ("application/zip",), 409: "Problem"}, [], "Generar el paquete de protección (.zip)"),
    ("get", PID + "/protection-packages", "listProtectionPackages", "reportes", "user", None, {200: "PackageList"},
     [], "Paquetes generados"),
    ("get", "/admin/stats", "getAdminStats", "administración", "admin", None, {200: "AdminStats", 403: "Problem"},
     [Q("days", {"type": "integer", "minimum": 1, "maximum": 365, "default": 30})], "Métricas anónimas"),
    ("get", "/admin/audit-log", "listAuditLog", "administración", "admin", None, {200: "AuditLog", 403: "Problem"},
     [Q("limit", {"type": "integer", "minimum": 1, "maximum": 200}), Q("before_id", I), Q("event_type", S),
      Q("user_id", U), Q("since", DT)], "Bitácora (paginada por id)"),
]

PATH_PARAMS = {"project_id": U, "operation_id": U, "identity_id": U, "resource_id": U, "finding_id": U, "number": I}


def _content(spec) -> dict:
    if isinstance(spec, tuple):
        # Cada elemento es "tipo/mime" (cuerpo libre) o ("tipo/mime", "Esquema").
        out = {}
        for item in spec:
            mime, schema = item if isinstance(item, tuple) else (item, None)
            # Libre: JSON o YAML (un documento), HTML, Excel, zip o SSE.
            out[mime] = {"schema": ref(schema) if schema else (ANY if "json" in mime or "yaml" in mime
                                                                else {"type": "string"})}
        return out
    return {("application/problem+json" if spec == "Problem" else "application/json"): {"schema": ref(spec)}}


def build_spec() -> dict[str, Any]:
    _, defs = models_json_schema([(m, "validation") for m in INPUT_MODELS] +
                                 [(m, "serialization") for m in OUTPUT_MODELS], ref_template=REF)
    components = {**defs.get("$defs", {}), **RESPONSES}
    paths: dict[str, dict] = {}
    for method, path, op_id, tag, access, body, responses, query, summary in OPERATIONS:
        params = [{"name": p, "in": "path", "required": True, "schema": PATH_PARAMS[p]}
                  for p in PATH_PARAMS if "{" + p + "}" in path] + list(query)
        op: dict[str, Any] = {"operationId": op_id, "tags": [tag], "summary": summary}
        if params:
            op["parameters"] = params
        if access == "public":
            op["security"] = []
        elif access == "admin":
            op["description"] = "Solo administradores con MFA activo y una sesión iniciada con el segundo factor."
        if isinstance(body, tuple):
            op["requestBody"] = {"required": True, "content": {m: {"schema": {"type": "string"}} for m in body}}
        elif body:
            optional = body in ("IdentityTestIn", "DiscoverIn")
            op["requestBody"] = {"required": not optional, "content": {"application/json": {"schema": ref(body)}}}
        resp: dict[str, Any] = {}
        for status, spec in responses.items():
            resp[str(status)] = {"description": "Sin contenido" if spec is None else "OK" if status < 400 else "Error"}
            if spec is not None:
                resp[str(status)]["content"] = _content(spec)
        if access != "public":
            resp.setdefault("401", {"description": "Sin sesión válida",
                                    "content": {"application/problem+json": {"schema": ref("Problem")}}})
        resp.setdefault("default", {"description": "Error (problem+json con un code estable)",
                                    "content": {"application/problem+json": {"schema": ref("Problem")}}})
        op["responses"] = resp
        paths.setdefault(path, {})[method] = op
    return {
        "openapi": "3.1.0",
        "info": {"title": "Kotaro · plataforma de auditoría de APIs", "version": __version__,
                 "description": "Audita APIs externas con permiso de su dueño y entrega recomendaciones y un "
                                "paquete de protección. Errores: RFC 9457 (application/problem+json) con `code` "
                                "estable. Guía: docs/plataforma/frontend.md."},
        "servers": [{"url": "https://localhost:9443"}],
        "security": [{"bearer": []}],
        "tags": [{"name": t} for t in dict.fromkeys(o[3] for o in OPERATIONS)],
        "paths": paths,
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},
                       "schemas": components},
    }


def dump_yaml() -> str:
    import yaml
    dumper = type("NoAliases", (yaml.SafeDumper,), {"ignore_aliases": lambda self, data: True})
    header = "# Contrato de la plataforma Kotaro (generado: python -m app.openapi_spec > app/openapi.yaml)\n"
    return header + yaml.dump(build_spec(), Dumper=dumper, sort_keys=False, allow_unicode=True, width=120)


if __name__ == "__main__":
    import sys
    sys.stdout.write(dump_yaml())
