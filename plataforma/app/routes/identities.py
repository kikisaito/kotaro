"""Identidades de prueba y recursos por identidad (fase 5; hindama F-05 y F-06).

    GET    /projects/<id>/identities                       200  identidades (la anónima siempre existe)
    POST   /projects/<id>/identities                       201  alta, con la credencial cifrada
    PATCH  /projects/<id>/identities/<iid>                 200  nombre, rol o credencial nueva
    DELETE /projects/<id>/identities/<iid>                 204  baja lógica: borra la credencial y sus recursos
    POST   /projects/<id>/identities/<iid>/test            200  prueba la credencial contra una operación protegida
    GET    /projects/<id>/resources                        200  recursos (?identity_id=)
    POST   /projects/<id>/resources                        201  alta manual
    PATCH  /projects/<id>/resources/<rid>                  200  corrige dueño, tipo o valor
    DELETE /projects/<id>/resources/<rid>                  204
    POST   /projects/<id>/resources/discover               200  descubre recursos con GET de listado como cada identidad

Probar y descubrir envían peticiones a la API del usuario: exigen el proyecto
verificado y van siempre por safe_http.
"""

from __future__ import annotations

import uuid

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from .. import verification as verif
from ..db import get_session
from ..engine.auth import AuthError, LoginOperation, open_session, seal, secret_of, suffix_of, unseal
from ..errors import ApiError
from ..models import OPEN_FINDING_STATUSES, ContractVersion, Identity, Operation, OperationVersion, Project, Resource
from ..schemas import (DiscoverIn, IdentityIn, IdentityPatch, IdentityTestIn, ResourceIn, ResourcePatch,
                       credential_problem)
from ..security.crypto import DecryptionError
from ..security.decorators import require_auth
from ..security.events import record_event
from ..security.safe_http import BlockedDestination, FetchError, SafeClient
from ..validation import parse_json

bp = Blueprint("identities", __name__)
PROTECTED = ("authenticated", "owner_only", "owner_or_admin", "admin_only")
MAX_DISCOVERY_REQUESTS = 100


def _config():
    return current_app.extensions["kotaro.config"]


def _project_or_404(project_id) -> Project:
    project = get_session().get(Project, project_id)
    if project is None:
        raise ApiError(404)
    return project


def _identity_or_404(project: Project, identity_id) -> Identity:
    identity = get_session().scalar(select(Identity).where(
        Identity.project_id == project.id, Identity.id == identity_id, Identity.deleted_at.is_(None)))
    if identity is None:
        raise ApiError(404)
    return identity


def _require_verified(project: Project) -> None:
    if project.verification_status != "verified":
        raise ApiError(409, "Verifica la propiedad de la API antes de enviarle peticiones",
                       code="project_not_verified")


def _client(project: Project) -> SafeClient:
    config, session, user = _config(), get_session(), g.current_user

    def blocked(exc: BlockedDestination) -> None:
        record_event(session, "destination_blocked", user.id, project_id=project.id,
                     host=exc.host or project.host, reason=exc.reason, during="identity")
        session.commit()

    return SafeClient(verif.target_for(project.host, project.is_lab, config.lab_mode, config.lab_targets),
                      on_block=blocked)


def _latest_path(operation_id) -> str | None:
    return get_session().scalar(
        select(OperationVersion.path).join(ContractVersion, ContractVersion.id == OperationVersion.contract_version_id)
        .where(OperationVersion.operation_id == operation_id).order_by(ContractVersion.number.desc()).limit(1))


def _url(project: Project, path: str) -> str:
    return project.base_url.rstrip("/") + path


def _login_op(project: Project, identity: Identity) -> LoginOperation | None:
    if identity.login_operation_id is None:
        return None
    op = get_session().get(Operation, identity.login_operation_id)
    path = _latest_path(op.id)
    return LoginOperation(op.method, _url(project, path))


def _session_for(project: Project, identity: Identity, client: SafeClient):
    credential = {}
    if identity.encrypted_credential is not None:
        try:
            credential = unseal(identity.id, identity.encrypted_credential)
        except DecryptionError:
            raise ApiError(409, "La credencial guardada no se puede descifrar; vuelve a cargarla",
                           code="credential_unreadable") from None
    return open_session(identity.auth_type, credential, identity.field_name, client, _login_op(project, identity))


def _out(identity: Identity, resources: int = 0) -> dict:
    return {
        "id": str(identity.id), "name": identity.name, "role": identity.role, "role_label": identity.role_label,
        "auth_type": identity.auth_type, "anonymous": identity.auth_type == "none",
        "credential_suffix": identity.credential_suffix, "field_name": identity.field_name,
        "login_operation_id": str(identity.login_operation_id) if identity.login_operation_id else None,
        "status": identity.status, "resources": resources,
        "last_tested_at": identity.last_tested_at.isoformat() if identity.last_tested_at else None,
        "last_test_status_code": identity.last_test_status_code,
    }


def _check_login_operation(project: Project, operation_id) -> None:
    op = get_session().scalar(select(Operation).where(Operation.project_id == project.id, Operation.id == operation_id))
    if op is None or op.retired_at is not None or op.method not in ("POST", "PUT"):
        raise ApiError(422, "La operación de login debe ser un POST o PUT vigente del contrato",
                       code="invalid_login_operation")


def _sealed(identity_id: uuid.UUID, auth_type: str, credential: dict) -> dict:
    return {"encrypted_credential": seal(identity_id, credential), "key_version": 1,
            "credential_suffix": suffix_of(secret_of(auth_type, credential))}


# --- Identidades ----------------------------------------------------------------------------

@bp.get("/projects/<uuid:project_id>/identities")
@require_auth
def list_identities(project_id):
    project, session = _project_or_404(project_id), get_session()
    counts = dict(session.execute(select(Resource.identity_id, func.count()).where(Resource.project_id == project.id)
                                  .group_by(Resource.identity_id)).all())
    identities = session.scalars(select(Identity).where(Identity.project_id == project.id, Identity.deleted_at.is_(None))
                                 .order_by(Identity.auth_type != "none", Identity.created_at)).all()
    return jsonify(items=[_out(i, counts.get(i.id, 0)) for i in identities])


@bp.post("/projects/<uuid:project_id>/identities")
@require_auth
def create_identity(project_id):
    data = parse_json(IdentityIn)
    project, session = _project_or_404(project_id), get_session()
    if data.auth_type == "login":
        _check_login_operation(project, data.login_operation_id)
    identity_id = uuid.uuid4()
    credential = data.credential.model_dump(exclude_none=True)
    try:
        session.execute(insert(Identity).values(
            id=identity_id, project_id=project.id, name=data.name, role=data.role, role_label=data.role_label,
            auth_type=data.auth_type, field_name=data.field_name,
            login_operation_id=data.login_operation_id if data.auth_type == "login" else None,
            **_sealed(identity_id, data.auth_type, credential)))
        record_event(session, "identity_created", g.current_user.id, project_id=project.id,
                     identity_id=identity_id, auth_type=data.auth_type, role=data.role)
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "Ya hay una identidad con ese nombre", code="identity_name_taken") from None
    return jsonify(_out(session.get(Identity, identity_id))), 201


@bp.patch("/projects/<uuid:project_id>/identities/<uuid:identity_id>")
@require_auth
def update_identity(project_id, identity_id):
    data = parse_json(IdentityPatch)
    project, session = _project_or_404(project_id), get_session()
    identity = _identity_or_404(project, identity_id)
    if identity.auth_type == "none":
        raise ApiError(409, "La identidad anónima no se modifica", code="anonymous_identity")
    values = {k: getattr(data, k) for k in ("name", "role", "role_label", "field_name") if k in data.model_fields_set}
    if "login_operation_id" in data.model_fields_set:
        if identity.auth_type != "login":
            raise ApiError(422, "Solo las identidades con login automático tienen operación de login",
                           code="validation_error")
        _check_login_operation(project, data.login_operation_id)
        values["login_operation_id"] = data.login_operation_id
    if data.credential is not None:
        credential = data.credential.model_dump(exclude_none=True)
        problem = credential_problem(identity.auth_type, credential, values.get("field_name", identity.field_name))
        if problem:
            raise ApiError(422, problem, code="validation_error")
        values |= _sealed(identity.id, identity.auth_type, credential) | {"status": "active"}
    if values:
        try:
            session.execute(update(Identity).where(Identity.id == identity.id).values(**values))
            session.commit()
        except IntegrityError:
            session.rollback()
            raise ApiError(409, "Ya hay una identidad con ese nombre", code="identity_name_taken") from None
        session.refresh(identity)
    return jsonify(_out(identity))


@bp.delete("/projects/<uuid:project_id>/identities/<uuid:identity_id>")
@require_auth
def delete_identity(project_id, identity_id):
    project, session = _project_or_404(project_id), get_session()
    identity = _identity_or_404(project, identity_id)
    if identity.auth_type == "none":
        raise ApiError(409, "La identidad anónima no se puede eliminar", code="anonymous_identity")
    # Baja lógica (modelo 7.1): la credencial se borra ya; los hallazgos y
    # resultados la siguen referenciando. Sus hallazgos abiertos se cierran.
    session.execute(delete(Resource).where(Resource.identity_id == identity.id))
    session.execute(update(Identity).where(Identity.id == identity.id).values(
        deleted_at=func.now(), encrypted_credential=None, key_version=None, credential_suffix=None))
    _close_findings(session, project, identity)
    record_event(session, "identity_deleted", g.current_user.id, project_id=project.id, identity_id=identity.id)
    session.commit()
    return "", 204


def _close_findings(session, project: Project, identity: Identity) -> None:
    from ..models import Finding
    from sqlalchemy import text

    open_ids = session.scalars(select(Finding.id).where(Finding.identity_id == identity.id,
                                                        Finding.status.in_(OPEN_FINDING_STATUSES))).all()
    for finding_id in open_ids:
        status = session.scalar(select(Finding.status).where(Finding.id == finding_id))
        session.execute(update(Finding).where(Finding.id == finding_id).values(
            status="resolved", resolution_reason="identity_deleted", resolved_at=func.now()))
        session.execute(text(
            "INSERT INTO platform.finding_events (project_id, finding_id, from_status, to_status, reason, user_id) "
            "VALUES (:p, :f, :s, 'resolved', 'identity_deleted', :u)"),
            {"p": project.id, "f": finding_id, "s": status, "u": g.current_user.id})


@bp.post("/projects/<uuid:project_id>/identities/<uuid:identity_id>/test")
@require_auth
def test_identity(project_id, identity_id):
    data = parse_json(IdentityTestIn) if request.content_length else IdentityTestIn()
    project, session = _project_or_404(project_id), get_session()
    identity = _identity_or_404(project, identity_id)
    _require_verified(project)
    op = _test_operation(project, data.operation_id)
    path = _latest_path(op.id)
    client = _client(project)
    try:
        auth = _session_for(project, identity, client)
        response = client.get(_url(project, path), headers=auth.apply({"Accept": "application/json"}),
                              max_bytes=64 * 1024)
        status, reason = response.status, None
    except AuthError as exc:
        status, reason = exc.status, exc.reason
    except BlockedDestination as exc:
        status, reason = None, exc.reason
    except FetchError as exc:
        status, reason = None, exc.reason
    ok = status is not None and 200 <= status < 300 and reason is None
    session.execute(update(Identity).where(Identity.id == identity.id).values(
        last_tested_at=func.now(), last_test_status_code=status,
        status="active" if ok or status not in (401,) else "expired_credential"))
    session.commit()
    # Solo el código de estado y el motivo: nunca la respuesta ni la credencial (RF-32).
    return jsonify(ok=ok, status_code=status, reason=reason, operation=f"{op.method} {path}")


def _test_operation(project: Project, operation_id) -> Operation:
    session = get_session()
    base = select(Operation).where(Operation.project_id == project.id, Operation.retired_at.is_(None),
                                   Operation.method == "GET")
    if operation_id is not None:
        op = session.scalar(base.where(Operation.id == operation_id))
        if op is None:
            raise ApiError(422, "La operación de prueba debe ser un GET vigente del contrato", code="invalid_test_operation")
        return op
    candidates = session.scalars(base.where(~Operation.normalized_path.contains("{}"))
                                 .order_by(Operation.normalized_path)).all()
    chosen = (next((o for o in candidates if o.policy in PROTECTED), None)
              or next((o for o in candidates if o.suggested_policy in PROTECTED), None))
    if chosen is None:
        raise ApiError(409, "No hay una operación GET protegida y sin parámetros para probar; indica una",
                       code="no_test_operation")
    return chosen


# --- Recursos ---------------------------------------------------------------------------------

def _resource_out(r: Resource, names: dict) -> dict:
    return {"id": str(r.id), "identity_id": str(r.identity_id), "identity_name": names.get(r.identity_id),
            "resource_type": r.resource_type, "value": r.value, "source": r.source}


def _names(session, project: Project) -> dict:
    return dict(session.execute(select(Identity.id, Identity.name).where(Identity.project_id == project.id)).all())


def _owner_identity(project: Project, identity_id) -> Identity:
    identity = _identity_or_404(project, identity_id)
    if identity.auth_type == "none":
        raise ApiError(422, "La identidad anónima no puede ser dueña de recursos", code="anonymous_identity")
    return identity


@bp.get("/projects/<uuid:project_id>/resources")
@require_auth
def list_resources(project_id):
    project, session = _project_or_404(project_id), get_session()
    stmt = select(Resource).where(Resource.project_id == project.id).order_by(Resource.resource_type, Resource.value)
    if request.args.get("identity_id"):
        try:
            stmt = stmt.where(Resource.identity_id == uuid.UUID(request.args["identity_id"]))
        except ValueError:
            raise ApiError(422, code="validation_error") from None
    names = _names(session, project)
    return jsonify(items=[_resource_out(r, names) for r in session.scalars(stmt)])


@bp.post("/projects/<uuid:project_id>/resources")
@require_auth
def create_resource(project_id):
    data = parse_json(ResourceIn)
    project, session = _project_or_404(project_id), get_session()
    _owner_identity(project, data.identity_id)
    try:
        rid = session.execute(insert(Resource).values(
            project_id=project.id, identity_id=data.identity_id, resource_type=data.resource_type,
            value=data.value, source="manual").returning(Resource.id)).scalar_one()
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "Ese recurso ya tiene dueño", code="resource_taken") from None
    return jsonify(_resource_out(session.get(Resource, rid), _names(session, project))), 201


def _resource_or_404(project: Project, resource_id) -> Resource:
    resource = get_session().scalar(select(Resource).where(Resource.project_id == project.id,
                                                           Resource.id == resource_id))
    if resource is None:
        raise ApiError(404)
    return resource


@bp.patch("/projects/<uuid:project_id>/resources/<uuid:resource_id>")
@require_auth
def update_resource(project_id, resource_id):
    data = parse_json(ResourcePatch)
    project, session = _project_or_404(project_id), get_session()
    resource = _resource_or_404(project, resource_id)
    values = data.model_dump(exclude_unset=True)
    if "identity_id" in values:
        _owner_identity(project, values["identity_id"])
    if values:
        try:
            session.execute(update(Resource).where(Resource.id == resource.id).values(**values))
            session.commit()
        except IntegrityError:
            session.rollback()
            raise ApiError(409, "Ese recurso ya tiene dueño", code="resource_taken") from None
        session.refresh(resource)
    return jsonify(_resource_out(resource, _names(session, project)))


@bp.delete("/projects/<uuid:project_id>/resources/<uuid:resource_id>")
@require_auth
def delete_resource(project_id, resource_id):
    project, session = _project_or_404(project_id), get_session()
    session.execute(delete(Resource).where(Resource.id == _resource_or_404(project, resource_id).id))
    session.commit()
    return "", 204


def _listings(session, project: Project) -> list[tuple[Operation, str, list[tuple[str, str]]]]:
    """Operaciones GET de listado (sin parámetros) con su operación de detalle "<listado>/{}"."""
    ops = session.scalars(select(Operation).where(Operation.project_id == project.id,
                                                  Operation.retired_at.is_(None), Operation.method == "GET")).all()
    details = {o.normalized_path: o for o in ops if o.normalized_path.endswith("/{}") and o.resource_parameters}
    out = []
    for op in ops:
        if "{}" in op.normalized_path:
            continue
        detail = details.get(op.normalized_path.rstrip("/") + "/{}")
        if detail is None:
            continue
        # El objeto del listado suele traer el identificador como "id" aunque la ruta
        # de detalle lo llame "orderId": se prueban los tres nombres.
        fields = [(name, p["type"]) for p in detail.resource_parameters for name in dict.fromkeys((p["name"], "id", "uuid"))]
        out.append((op, _latest_path(op.id), fields))
    return out


def _values(payload, field: str) -> set[str]:
    """Valores de `field` en cualquier lista de objetos de la respuesta (o en un objeto suelto)."""
    found: set[str] = set()
    stack, budget = [payload], 5000
    while stack and budget:
        budget -= 1
        node = stack.pop()
        if isinstance(node, dict):
            value = node.get(field)
            if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value)) <= 200:
                found.add(str(value))
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend(node)
    return found


@bp.post("/projects/<uuid:project_id>/resources/discover")
@require_auth
def discover_resources(project_id):
    import json

    parse_json(DiscoverIn) if request.content_length else DiscoverIn()
    project, session = _project_or_404(project_id), get_session()
    _require_verified(project)
    identities = session.scalars(select(Identity).where(
        Identity.project_id == project.id, Identity.deleted_at.is_(None), Identity.auth_type != "none",
        Identity.status == "active")).all()
    listings = _listings(session, project)
    if not identities or not listings:
        raise ApiError(409, "Hacen falta identidades activas y operaciones de listado con su detalle en el contrato",
                       code="nothing_to_discover")
    client = _client(project)
    seen: dict[tuple[str, str], set[uuid.UUID]] = {}
    errors, requests = [], 0
    for identity in identities:
        try:
            auth = _session_for(project, identity, client)
        except (AuthError, FetchError, BlockedDestination) as exc:
            errors.append({"identity": identity.name, "reason": getattr(exc, "reason", "error")})
            continue
        for op, path, fields in listings:
            if requests >= MAX_DISCOVERY_REQUESTS:
                break
            requests += 1
            try:
                response = client.get(_url(project, path), headers=auth.apply({"Accept": "application/json"}),
                                      max_bytes=512 * 1024)
            except (FetchError, BlockedDestination) as exc:
                errors.append({"identity": identity.name, "operation": f"GET {path}", "reason": exc.reason})
                continue
            if not 200 <= response.status < 300:
                continue
            try:
                payload = json.loads(response.body or b"null")
            except (ValueError, RecursionError):
                continue
            for name, rtype in fields:
                for value in _values(payload, name):
                    seen.setdefault((rtype, value), set()).add(identity.id)

    existing = set(session.execute(select(Resource.resource_type, Resource.value)
                                   .where(Resource.project_id == project.id)).all())
    created, ambiguous = 0, []
    for (rtype, value), owners in sorted(seen.items()):
        if len(owners) > 1:
            # Varias identidades ven el mismo objeto: no se sabe de quién es (puede
            # ser justamente un BOLA en el listado). Lo decide el usuario.
            ambiguous.append({"resource_type": rtype, "value": value})
            continue
        if (rtype, value) in existing:
            continue
        session.execute(insert(Resource).values(project_id=project.id, identity_id=next(iter(owners)),
                                                resource_type=rtype, value=value, source="discovered"))
        created += 1
    session.commit()
    return jsonify(created=created, ambiguous=ambiguous[:200], ambiguous_total=len(ambiguous),
                   requests=requests, errors=errors[:50])
