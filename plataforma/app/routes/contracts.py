"""Contrato OpenAPI, operaciones y política de acceso (fase 4).

    POST  /projects/<id>/contracts                    201  importa un contrato (cuerpo: el documento JSON o YAML)
    POST  /projects/<id>/contracts/import-url         201  lo descarga de una URL (por safe_http)
    GET   /projects/<id>/contracts                    200  versiones importadas
    GET   /projects/<id>/contracts/<n>                200  una versión: avisos y diferencias con la anterior
    GET   /projects/<id>/contracts/<n>/document       200  el documento original
    GET   /projects/<id>/operations                   200  operaciones con su política (?include_retired=1)
    PATCH /projects/<id>/operations/<op>              200  confirma o cambia la política de una operación
    PATCH /projects/<id>/operations                   200  la misma política para varias operaciones

La política sugerida nunca se usa sin que el usuario la confirme (RN-08 de hindama).
"""

from __future__ import annotations

import json

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func, insert, select, update

from ..db import get_session
from ..errors import ApiError
from ..models import ContractVersion, Operation, OperationVersion, Project
from ..openapi_import import MAX_BYTES, POLICIES, ContractError, parse_contract
from ..schemas import ContractUrlIn, OperationPatch, OperationsBulkIn
from ..security.decorators import require_auth
from ..security.events import record_event
from ..security.safe_http import BlockedDestination, FetchError, SafeClient, Target, authority_of
from ..validation import parse_json

bp = Blueprint("contracts", __name__)

OWNER_POLICIES = ("owner_only", "owner_or_admin")
_YAML_TYPES = {"application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml", "application/openapi+yaml"}
_JSON_TYPES = {"application/json", "application/openapi+json"}


def _config():
    return current_app.extensions["kotaro.config"]


def _project_or_404(project_id) -> Project:
    project = get_session().get(Project, project_id)
    if project is None:
        raise ApiError(404)
    return project


def _invalid(exc: ContractError) -> ApiError:
    return ApiError(422, exc.detail, code="invalid_contract", extra={"reason": exc.code})


# --- Importar -----------------------------------------------------------------------------

def _version_map(session, version_id) -> dict:
    rows = session.execute(select(OperationVersion, Operation.method).join(
        Operation, Operation.id == OperationVersion.operation_id).where(
        OperationVersion.contract_version_id == version_id)).all()
    return {ov.operation_id: (method, ov.path, json.dumps([ov.parameters, ov.security, ov.schemas], sort_keys=True))
            for ov, method in rows}


def _diff(session, previous_id, current_id) -> dict:
    old = _version_map(session, previous_id) if previous_id else {}
    new = _version_map(session, current_id)
    label = lambda m: f"{m[0]} {m[1]}"  # noqa: E731
    return {
        "added": sorted(label(new[i]) for i in new.keys() - old.keys()),
        "removed": sorted(label(old[i]) for i in old.keys() - new.keys()),
        "modified": sorted(label(new[i]) for i in new.keys() & old.keys() if new[i][2] != old[i][2]),
    }


def _store(project: Project, raw: bytes, source: str, source_url: str | None) -> dict:
    try:
        parsed = parse_contract(raw, project.base_url)
    except ContractError as exc:
        raise _invalid(exc) from None
    session = get_session()
    previous = session.scalar(select(ContractVersion.id).where(ContractVersion.project_id == project.id)
                              .order_by(ContractVersion.number.desc()).limit(1))
    version_id, number = session.execute(insert(ContractVersion).values(
        project_id=project.id, document=raw, source=source, source_url=source_url, format=parsed.format,
        openapi_version=parsed.openapi_version, sha256=parsed.sha256, warnings=parsed.warnings,
    ).returning(ContractVersion.id, ContractVersion.number)).one()

    existing = {(o.method, o.normalized_path): o for o in session.scalars(
        select(Operation).where(Operation.project_id == project.id))}
    present = set()
    rows = []
    for op in parsed.operations:
        current = existing.get((op.method, op.normalized_path))
        if current is None:
            op_id = session.execute(insert(Operation).values(
                project_id=project.id, method=op.method, normalized_path=op.normalized_path,
                suggested_policy=op.suggested_policy, resource_parameters=op.resource_parameters,
            ).returning(Operation.id)).scalar_one()
        else:
            op_id = current.id
            values = {"suggested_policy": op.suggested_policy, "retired_at": None}
            if current.modified_at is None:  # nunca editada: recibe la propuesta completa
                values["resource_parameters"] = op.resource_parameters
            session.execute(update(Operation).where(Operation.id == op_id).values(**values))
        present.add(op_id)
        rows.append({"project_id": project.id, "contract_version_id": version_id, "operation_id": op_id,
                     "path": op.path, "openapi_operation_id": op.operation_id, "parameters": op.parameters,
                     "security": op.security, "schemas": op.schemas})
    session.execute(insert(OperationVersion), rows)
    retired = [o.id for o in existing.values() if o.id not in present and o.retired_at is None]
    if retired:
        session.execute(update(Operation).where(Operation.id.in_(retired)).values(retired_at=func.now()))
        _close_retired_findings(session, project, retired)
    diff = _diff(session, previous, version_id)
    record_event(session, "contract_imported", g.current_user.id, project_id=project.id, host=project.host,
                 number=number, source=source, operations=len(parsed.operations), warnings=len(parsed.warnings))
    session.commit()
    return {"number": number, "source": source, "source_url": source_url, "format": parsed.format,
            "openapi_version": parsed.openapi_version, "title": parsed.title, "sha256": parsed.sha256,
            "operations": len(parsed.operations), "warnings": parsed.warnings, "diff": diff}


@bp.post("/projects/<uuid:project_id>/contracts")
@require_auth
def import_file(project_id):
    project = _project_or_404(project_id)
    mimetype = request.mimetype
    if mimetype not in _YAML_TYPES | _JSON_TYPES:
        raise ApiError(415, "El contrato se envía como application/json o application/yaml", code="unsupported_media_type")
    request.max_content_length = MAX_BYTES + 1024  # el límite general (16 KB) no aplica al contrato
    raw = request.get_data(cache=False)
    return jsonify(_store(project, raw, "file", None)), 201


@bp.post("/projects/<uuid:project_id>/contracts/import-url")
@require_auth
def import_url(project_id):
    data = parse_json(ContractUrlIn)
    project, config = _project_or_404(project_id), _config()
    # Excepción de RN-01 (hindama): el contrato puede estar en otro host (por
    # ejemplo, un repositorio), sin verificar su propiedad, pero siempre por la
    # guardia SSRF: nunca a la red interna.
    try:
        authority = authority_of(data.url)
    except BlockedDestination as exc:
        raise ApiError(422, "La URL del contrato no es válida", code="destination_not_allowed",
                       extra={"reason": exc.reason}) from None
    lab = config.lab_mode and authority in config.lab_targets

    def blocked(exc: BlockedDestination) -> None:
        session = get_session()
        record_event(session, "destination_blocked", g.current_user.id, project_id=project.id,
                     host=exc.host or authority, reason=exc.reason, during="contract_import")
        session.commit()

    try:
        response = SafeClient(Target(authority, lab=lab), on_block=blocked).get(
            data.url, max_bytes=MAX_BYTES, headers={"Accept": "application/json, application/yaml"})
    except BlockedDestination as exc:
        raise ApiError(422, "La URL del contrato no es un destino permitido", code="destination_not_allowed",
                       extra={"reason": exc.reason}) from None
    except FetchError as exc:
        raise ApiError(422, "No se pudo descargar el contrato", code="contract_download_failed",
                       extra={"reason": exc.reason}) from None
    if response.status != 200:
        raise ApiError(422, "No se pudo descargar el contrato", code="contract_download_failed",
                       extra={"reason": "http_status", "status": response.status})
    if response.truncated:
        raise _invalid(ContractError("too_large", "El documento supera los 5 MB"))
    return jsonify(_store(project, response.body, "url", data.url[:2048])), 201


# --- Consultar ----------------------------------------------------------------------------------

def _versions(session, project_id):
    counts = dict(session.execute(select(OperationVersion.contract_version_id, func.count())
                                  .where(OperationVersion.project_id == project_id)
                                  .group_by(OperationVersion.contract_version_id)).all())
    versions = session.scalars(select(ContractVersion).where(ContractVersion.project_id == project_id)
                               .order_by(ContractVersion.number.desc())).all()
    return versions, counts


def _version_out(v: ContractVersion, operations: int) -> dict:
    return {"number": v.number, "source": v.source, "source_url": v.source_url, "format": v.format,
            "openapi_version": v.openapi_version, "sha256": v.sha256, "created_at": v.created_at.isoformat(),
            "operations": operations, "warnings": len(v.warnings)}


@bp.get("/projects/<uuid:project_id>/contracts")
@require_auth
def list_contracts(project_id):
    project, session = _project_or_404(project_id), get_session()
    versions, counts = _versions(session, project.id)
    return jsonify(items=[_version_out(v, counts.get(v.id, 0)) for v in versions])


def _version_or_404(project, number) -> ContractVersion:
    version = get_session().scalar(select(ContractVersion).where(
        ContractVersion.project_id == project.id, ContractVersion.number == number))
    if version is None:
        raise ApiError(404)
    return version


@bp.get("/projects/<uuid:project_id>/contracts/<int:number>")
@require_auth
def get_contract(project_id, number):
    project, session = _project_or_404(project_id), get_session()
    version = _version_or_404(project, number)
    previous = session.scalar(select(ContractVersion.id).where(
        ContractVersion.project_id == project.id, ContractVersion.number < number)
        .order_by(ContractVersion.number.desc()).limit(1))
    operations = session.scalar(select(func.count()).select_from(OperationVersion).where(
        OperationVersion.contract_version_id == version.id))
    return jsonify(_version_out(version, operations) | {"warnings": version.warnings,
                                                         "diff": _diff(session, previous, version.id)})


@bp.get("/projects/<uuid:project_id>/contracts/<int:number>/document")
@require_auth
def get_document(project_id, number):
    version = _version_or_404(_project_or_404(project_id), number)
    mimetype = "application/json" if version.format == "json" else "application/yaml"
    return current_app.response_class(version.document, mimetype=mimetype, headers={
        "Content-Disposition": f'attachment; filename="contrato-v{number}.{version.format}"'})


# --- Operaciones y política -------------------------------------------------------------------------

def _operations(session, project_id, include_retired: bool):
    latest = (select(OperationVersion.operation_id, OperationVersion.path, OperationVersion.openapi_operation_id,
                     OperationVersion.parameters, OperationVersion.security,
                     func.row_number().over(partition_by=OperationVersion.operation_id,
                                            order_by=ContractVersion.number.desc()).label("rn"))
              .join(ContractVersion, ContractVersion.id == OperationVersion.contract_version_id)
              .where(OperationVersion.project_id == project_id).subquery())
    stmt = (select(Operation, latest.c.path, latest.c.openapi_operation_id, latest.c.parameters, latest.c.security)
            .join(latest, (latest.c.operation_id == Operation.id) & (latest.c.rn == 1))
            .where(Operation.project_id == project_id).order_by(latest.c.path, Operation.method))
    if not include_retired:
        stmt = stmt.where(Operation.retired_at.is_(None))
    return session.execute(stmt).all()


def _operation_out(op: Operation, path, operation_id, parameters, security) -> dict:
    return {
        "id": str(op.id), "method": op.method, "path": path, "normalized_path": op.normalized_path,
        "operation_id": operation_id, "suggested_policy": op.suggested_policy, "policy": op.policy,
        "confirmed": op.policy is not None, "owner_field": op.owner_field,
        "resource_parameters": op.resource_parameters, "retired": op.retired_at is not None,
        "declares_security": bool(security),
        "parameters": [{"name": p.get("name"), "in": p.get("in"), "required": bool(p.get("required"))}
                       for p in parameters if isinstance(p, dict)],
    }


@bp.get("/projects/<uuid:project_id>/operations")
@require_auth
def list_operations(project_id):
    project, session = _project_or_404(project_id), get_session()
    include = request.args.get("include_retired") in ("1", "true")
    rows = _operations(session, project.id, include)
    items = [_operation_out(*row) for row in rows]
    return jsonify(items=items, summary={
        "total": len(items), "confirmed": sum(i["confirmed"] for i in items),
        "pending": sum(not i["confirmed"] for i in items)})


def _policy_values(op_owner_field: str | None, policy, owner_field, user_id) -> dict:
    if policy is not None and policy not in POLICIES:
        raise ApiError(422, "Plantilla de política desconocida", code="validation_error")
    field = owner_field if owner_field is not None else op_owner_field
    if policy in OWNER_POLICIES and not field:
        raise ApiError(422, "Esta plantilla necesita el campo que identifica al dueño", code="owner_field_required")
    return {"policy": policy, "owner_field": field if policy in OWNER_POLICIES else None,
            "confirmed_at": func.now() if policy else None, "modified_at": func.now(), "modified_by": user_id}


@bp.patch("/projects/<uuid:project_id>/operations/<uuid:operation_id>")
@require_auth
def update_operation(project_id, operation_id):
    data = parse_json(OperationPatch)
    project, session = _project_or_404(project_id), get_session()
    op = session.scalar(select(Operation).where(Operation.project_id == project.id, Operation.id == operation_id))
    if op is None:
        raise ApiError(404)
    sent = data.model_fields_set
    values = {}
    if "policy" in sent or "owner_field" in sent:
        values |= _policy_values(op.owner_field, data.policy if "policy" in sent else op.policy,
                                 data.owner_field, g.current_user.id)
    if "resource_parameters" in sent:
        path_params = {p for p in op.normalized_path.split("/") if p == "{}"}
        if data.resource_parameters and not path_params:
            raise ApiError(422, "La operación no tiene parámetros de ruta", code="validation_error")
        values |= {"resource_parameters": [p.model_dump() for p in data.resource_parameters or []],
                   "modified_at": func.now(), "modified_by": g.current_user.id}
    if values:
        session.execute(update(Operation).where(Operation.id == op.id).values(**values))
        session.commit()
    row = next(r for r in _operations(session, project.id, True) if r[0].id == op.id)
    return jsonify(_operation_out(*row))


@bp.patch("/projects/<uuid:project_id>/operations")
@require_auth
def update_operations(project_id):
    data = parse_json(OperationsBulkIn)
    project, session = _project_or_404(project_id), get_session()
    ops = session.scalars(select(Operation).where(Operation.project_id == project.id,
                                                  Operation.id.in_(data.operation_ids))).all()
    if len(ops) != len(set(data.operation_ids)):
        raise ApiError(404, "Alguna operación no existe en este proyecto")
    for op in ops:
        session.execute(update(Operation).where(Operation.id == op.id).values(
            **_policy_values(op.owner_field, data.policy, data.owner_field, g.current_user.id)))
    session.commit()
    return jsonify(updated=len(ops))


def _close_retired_findings(session, project, operation_ids) -> None:
    """Modelo 7: los hallazgos abiertos de una operación retirada pasan a resolved (operation_retired)."""
    from sqlalchemy import text
    rows = session.execute(text(
        "SELECT id, status FROM platform.findings WHERE project_id = :p AND operation_id = ANY(:ops) "
        "AND status IN ('new', 'persistent', 'regression') FOR UPDATE"), {"p": project.id, "ops": list(operation_ids)}).all()
    for row in rows:
        session.execute(text("UPDATE platform.findings SET status = 'resolved', resolution_reason = 'operation_retired', "
                             "resolved_at = now() WHERE id = :f"), {"f": row.id})
        session.execute(text(
            "INSERT INTO platform.finding_events (project_id, finding_id, from_status, to_status, reason, user_id) "
            "VALUES (:p, :f, :s, 'resolved', 'operation_retired', :u)"),
            {"p": project.id, "f": row.id, "s": row.status, "u": g.current_user.id})
