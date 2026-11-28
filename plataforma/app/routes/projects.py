"""Proyectos y verificación de propiedad (fase 3).

    GET    /projects                                 200  los proyectos del usuario, con su resumen
    POST   /projects                                 201  proyecto nuevo (exige términos aceptados)
    GET    /projects/<id>                            200  detalle y resumen
    PATCH  /projects/<id>                            200  nombre, descripción o URL base (otro host = verificar de nuevo)
    DELETE /projects/<id>                            204  borra el proyecto y todo su contenido (confirmación escrita)
    GET    /projects/<id>/verification               200  código e instrucciones para verificar
    POST   /projects/<id>/verification/check         200  comprueba la verificación (file, dns o lab)

Un proyecto ajeno responde 404, igual que uno que no existe: no se revela qué
identificadores existen. Lo garantiza también la RLS (modelo de datos, 5.1).
"""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit, urlunsplit

from flask import Blueprint, current_app, g, jsonify
from sqlalchemy import delete, func, insert, select, update

from ..db import get_session
from ..errors import ApiError
from ..models import ACTIVE_RUN_STATUSES, OPEN_FINDING_STATUSES, DailyMetric, Finding, Project, Run
from ..schemas import ProjectDeleteIn, ProjectIn, ProjectPatch, VerificationCheckIn
from ..security.decorators import require_auth
from ..security.events import record_event
from ..security.safe_http import BlockedDestination, SafeClient, authority_of, ip_is_blocked, split_authority
from ..validation import parse_json
from .. import verification as verif

bp = Blueprint("projects", __name__)

SEVERITIES = ("critical", "high", "medium", "low", "info")
# Nombres que nunca apuntan a una API pública (RF-11): sin el modo laboratorio, fuera.
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")


def _config():
    return current_app.extensions["kotaro.config"]


def _not_allowed(reason: str) -> ApiError:
    return ApiError(422, "La URL base no es un destino permitido", code="destination_not_allowed",
                    extra={"reason": reason})


def normalize_base_url(raw: str) -> tuple[str, str, bool]:
    """(base_url canónica, host[:puerto], is_lab) o ApiError 422 si no es un destino permitido."""
    config = _config()
    parts = urlsplit(raw.strip())
    if parts.query or parts.fragment:
        raise _not_allowed("query_or_fragment")
    try:
        authority = authority_of(raw.strip())
    except BlockedDestination as exc:
        raise _not_allowed(exc.reason) from None
    is_lab = config.lab_mode and authority in config.lab_targets
    host, _ = split_authority(authority)
    if not is_lab:
        try:
            if ip_is_blocked(host):
                raise _not_allowed("private_address")
        except ValueError:  # no es una IP: es un nombre
            if host == "localhost" or host.endswith(_LOCAL_SUFFIXES) or "." not in host:
                raise _not_allowed("local_name") from None
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, authority, path, "", "")), authority, is_lab


def _project_or_404(project_id) -> Project:
    project = get_session().get(Project, project_id)  # la RLS ya filtra por dueño
    if project is None:
        raise ApiError(404)
    return project


def _summary(session, project: Project) -> dict:
    counts = dict(session.execute(
        select(Finding.severity, func.count()).where(Finding.project_id == project.id,
                                                     Finding.status.in_(OPEN_FINDING_STATUSES))
        .group_by(Finding.severity)).all())
    last = session.execute(select(Run.number, Run.status, Run.created_at, Run.finished_at)
                           .where(Run.project_id == project.id).order_by(Run.number.desc()).limit(1)).first()
    completed = session.scalar(select(func.count()).select_from(Run).where(
        Run.project_id == project.id, Run.status == "completed"))
    open_total = sum(counts.values())
    return {
        "open_findings": {s: counts.get(s, 0) for s in SEVERITIES} | {"total": open_total},
        "last_run": None if last is None else {
            "number": last.number, "status": last.status,
            "created_at": last.created_at.isoformat(),
            "finished_at": last.finished_at.isoformat() if last.finished_at else None},
        # Concluido (modelo 4.4): al menos una ejecución completada y nada abierto.
        "concluded": bool(completed) and open_total == 0,
    }


def _out(project: Project, session=None) -> dict:
    return {
        "id": str(project.id), "name": project.name, "description": project.description,
        "base_url": project.base_url, "host": project.host, "is_lab": project.is_lab,
        "verification": {"status": project.verification_status, "method": project.verification_method,
                         "verified_at": project.verified_at.isoformat() if project.verified_at else None},
        "created_at": project.created_at.isoformat(), "updated_at": project.updated_at.isoformat(),
        "summary": _summary(session or get_session(), project),
    }


def _bump(session, metric: str) -> None:
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    stmt = pg_insert(DailyMetric).values(date=func.current_date(), metric=metric, value=1)
    session.execute(stmt.on_conflict_do_update(index_elements=["date", "metric"],
                                               set_={"value": DailyMetric.value + 1}))


# --- CRUD -------------------------------------------------------------------------------

@bp.get("/projects")
@require_auth
def list_projects():
    session = get_session()
    projects = session.scalars(select(Project).order_by(Project.created_at.desc()).limit(200)).all()
    return jsonify(items=[_out(p, session) for p in projects])


@bp.post("/projects")
@require_auth
def create_project():
    data = parse_json(ProjectIn)
    user, session = g.current_user, get_session()
    if user.terms_version != _config().terms_version:
        raise ApiError(409, "Acepta los términos de uso responsable antes de crear un proyecto",
                       code="terms_required", extra={"current_version": _config().terms_version})
    base_url, authority, is_lab = normalize_base_url(data.base_url)
    project_id = session.execute(insert(Project).values(
        owner_id=user.id, name=data.name, description=data.description, base_url=base_url, host=authority,
        is_lab=is_lab, verification_code=secrets.token_urlsafe(32),
    ).returning(Project.id)).scalar_one()
    record_event(session, "project_created", user.id, project_id=project_id, host=authority, is_lab=is_lab)
    _bump(session, "projects_created")
    session.commit()
    return jsonify(_out(session.get(Project, project_id))), 201


@bp.get("/projects/<uuid:project_id>")
@require_auth
def get_project(project_id):
    return jsonify(_out(_project_or_404(project_id)))


@bp.patch("/projects/<uuid:project_id>")
@require_auth
def update_project(project_id):
    data = parse_json(ProjectPatch)
    project, session = _project_or_404(project_id), get_session()
    values = {k: v for k, v in data.model_dump(exclude_unset=True).items() if k in ("name", "description")}
    if data.base_url is not None:
        base_url, authority, is_lab = normalize_base_url(data.base_url)
        if is_lab != project.is_lab:
            raise ApiError(422, "Un proyecto de laboratorio no puede pasar a ser público ni al revés",
                           code="lab_mismatch")
        values |= {"base_url": base_url, "host": authority}
        if authority != project.host:
            # El trigger de la BD devuelve el proyecto a "pending": se registra la pérdida.
            record_event(session, "verification_lost", g.current_user.id, project_id=project.id,
                         host=project.host, reason="host_changed")
    if values:
        session.execute(update(Project).where(Project.id == project.id).values(**values))
        session.commit()
        session.refresh(project)
    return jsonify(_out(project))


@bp.delete("/projects/<uuid:project_id>")
@require_auth
def delete_project(project_id):
    data = parse_json(ProjectDeleteIn)
    project, session = _project_or_404(project_id), get_session()
    if data.confirm_name.strip() != project.name:
        raise ApiError(422, "Escribe el nombre del proyecto para confirmar", code="confirmation_mismatch")
    if session.scalar(select(func.count()).select_from(Run).where(
            Run.project_id == project.id, Run.status.in_(ACTIVE_RUN_STATUSES))):
        raise ApiError(409, "Cancela la ejecución activa antes de eliminar el proyecto", code="active_runs")
    record_event(session, "project_deleted", g.current_user.id, project_id=project.id, host=project.host)
    session.execute(delete(Project).where(Project.id == project.id))
    session.commit()
    return "", 204


# --- Verificación de propiedad ----------------------------------------------------------------

@bp.get("/projects/<uuid:project_id>/verification")
@require_auth
def verification_instructions(project_id):
    project = _project_or_404(project_id)
    host, _ = split_authority(project.host)
    scheme = project.base_url.split("://", 1)[0]
    config = _config()
    return jsonify(
        status=project.verification_status, method=project.verification_method,
        verified_at=project.verified_at.isoformat() if project.verified_at else None,
        code=project.verification_code,
        methods={
            "file": {"url": f"{scheme}://{project.host}{verif.WELL_KNOWN_PATH}", "content": project.verification_code},
            "dns": {"name": host, "type": "TXT", "value": f"{verif.DNS_PREFIX}{project.verification_code}"},
            "lab": {"available": bool(project.is_lab and config.lab_mode and project.host in config.lab_targets)},
        },
    )


@bp.post("/projects/<uuid:project_id>/verification/check")
@require_auth
def verification_check(project_id):
    data = parse_json(VerificationCheckIn)
    project, session, config = _project_or_404(project_id), get_session(), _config()
    user = g.current_user

    def blocked(exc: BlockedDestination) -> None:
        record_event(session, "destination_blocked", user.id, project_id=project.id,
                     host=exc.host or project.host, reason=exc.reason, during="verification")

    if data.method == "lab":
        result = verif.check_lab(project.host, project.is_lab, config.lab_mode, config.lab_targets)
    elif project.is_lab:
        result = verif.VerificationResult(False, data.method, "lab_project")  # se verifican por el método lab
    elif data.method == "file":
        client = SafeClient(verif.target_for(project.host, project.is_lab, config.lab_mode, config.lab_targets),
                            on_block=blocked)
        result = verif.check_file(project.base_url, project.host, project.verification_code, client)
    else:
        result = verif.check_dns(project.host, project.verification_code, current_app.extensions.get(
            "kotaro.txt_resolver", verif.dns_txt_resolver))

    if not result.ok:
        record_event(session, "verification_failed", user.id, project_id=project.id, host=project.host,
                     method=result.method, reason=result.reason)
        session.commit()
        raise ApiError(422, "No se pudo verificar la propiedad de la API", code="verification_failed",
                       extra={"method": result.method, "reason": result.reason, "found": result.found})

    session.execute(update(Project).where(Project.id == project.id).values(
        verification_status="verified", verification_method=result.method,
        verified_at=func.now(), verified_host=Project.host))
    record_event(session, "project_verified", user.id, project_id=project.id, host=project.host,
                 method=result.method)
    session.commit()
    session.refresh(project)
    return jsonify(_out(project))
