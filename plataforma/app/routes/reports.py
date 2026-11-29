"""Reportes y paquete de protección (fase 10; ADR-019).

    GET  /projects/<id>/runs/<n>/report?format=json|html|xlsx  200  reporte de una ejecución terminada
    POST /projects/<id>/runs/<n>/protection-package           201  genera y descarga el .zip (solo de una completada)
    GET  /projects/<id>/protection-packages                   200  paquetes generados (sha256, mitigaciones)

El HTML lleva su propia CSP: sin scripts ni recursos externos; solo su hoja
de estilo, autorizada por hash.
"""

from __future__ import annotations

import re

from flask import Blueprint, Response, g, jsonify, request
from sqlalchemy import text

from .. import protection, reports
from ..db import get_session
from ..errors import ApiError
from ..models import Project, Run
from ..security.decorators import require_auth
from ..security.events import record_event

bp = Blueprint("reports", __name__)
FINISHED = ("completed", "cancelled", "failed")

HTML_CSP = f"default-src 'none'; style-src {reports.STYLE_HASH}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def _project_and_run(project_id, number):
    session = get_session()
    project = session.get(Project, project_id)          # la RLS ya filtra por dueño
    if project is None:
        raise ApiError(404)
    run = session.query(Run).filter(Run.project_id == project.id, Run.number == number).one_or_none()
    if run is None:
        raise ApiError(404)
    return session, project, run


def _filename(project: Project, run: Run, ext: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", project.name.lower()).strip("-")[:40] or "proyecto"
    return f"kotaro-{slug}-ejecucion-{run.number}.{ext}"


@bp.get("/projects/<uuid:project_id>/runs/<int:number>/report")
@require_auth
def run_report(project_id, number):
    session, project, run = _project_and_run(project_id, number)
    if run.status not in FINISHED:
        raise ApiError(409, "La ejecución todavía no terminó", code="run_not_finished")
    fmt = request.args.get("format", "json")
    report = reports.build_report(session, project, run)
    if fmt == "json":
        return jsonify(report)
    if fmt == "html":
        resp = Response(reports.render_html(report), mimetype="text/html")
        resp.headers["Content-Security-Policy"] = HTML_CSP
        resp.headers["Content-Disposition"] = f'inline; filename="{_filename(project, run, "html")}"'
        return resp
    if fmt == "xlsx":
        resp = Response(reports.render_xlsx(report),
                        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        resp.headers["Content-Disposition"] = f'attachment; filename="{_filename(project, run, "xlsx")}"'
        return resp
    raise ApiError(422, "format debe ser json, html o xlsx", code="validation_error")


@bp.post("/projects/<uuid:project_id>/runs/<int:number>/protection-package")
@require_auth
def create_package(project_id, number):
    session, project, run = _project_and_run(project_id, number)
    if run.status != "completed":
        raise ApiError(409, "El paquete de protección sale de una ejecución completada", code="run_not_completed")
    rows = session.execute(text("""
        SELECT f.id, f.module, f.finding_type, fo.severity, f.title, t.gateway_mitigation AS mitigation
          FROM platform.finding_occurrences fo
          JOIN platform.findings f ON f.id = fo.finding_id
          JOIN platform.finding_types t ON t.code = f.finding_type
         WHERE fo.run_id = :r AND f.dismissal_reason IS DISTINCT FROM 'false_positive'
         ORDER BY array_position(ARRAY['critical','high','medium','low','info'], fo.severity), f.title
    """), {"r": run.id}).mappings().all()
    login_paths = session.execute(text("""
        SELECT DISTINCT o.normalized_path FROM platform.identities i JOIN platform.operations o ON o.id = i.login_operation_id
         WHERE i.project_id = :p AND i.deleted_at IS NULL AND o.normalized_path NOT LIKE '%{}%'
    """), {"p": project.id}).scalars().all()
    try:
        package = protection.build(protection.PackageInput(project.name, project.base_url, run.number,
                                                           [dict(r) for r in rows], list(login_paths)))
    except protection.PackageError:
        raise ApiError(422, "La URL base no se puede usar en el paquete", code="package_invalid_target") from None
    session.execute(text(
        "INSERT INTO platform.protection_packages (project_id, run_id, finding_ids, mitigations, template_version, "
        "sha256, created_by) VALUES (:p, :r, CAST(:f AS uuid[]), CAST(:m AS text[]), :v, :s, :u)"),
        {"p": project.id, "r": run.id, "f": package.finding_ids, "m": package.mitigations,
         "v": protection.TEMPLATE_VERSION, "s": package.sha256, "u": g.current_user.id})
    record_event(session, "package_generated", g.current_user.id, project_id=project.id, host=project.host,
                 run=run.number, mitigations=package.mitigations, sha256=package.sha256)
    session.commit()
    resp = Response(package.data, status=201, mimetype="application/zip")
    resp.headers["Content-Disposition"] = f'attachment; filename="{_filename(project, run, "zip")}"'
    resp.headers["X-Package-SHA256"] = package.sha256
    return resp


@bp.get("/projects/<uuid:project_id>/protection-packages")
@require_auth
def list_packages(project_id):
    session = get_session()
    project = session.get(Project, project_id)
    if project is None:
        raise ApiError(404)
    rows = session.execute(text(
        "SELECT pp.id, r.number AS run, pp.mitigations, cardinality(pp.finding_ids) AS findings, pp.template_version, "
        "pp.sha256, pp.created_at FROM platform.protection_packages pp JOIN platform.runs r ON r.id = pp.run_id "
        "WHERE pp.project_id = :p ORDER BY pp.created_at DESC LIMIT 100"), {"p": project.id}).all()
    return jsonify(items=[{"id": str(r.id), "run": r.run, "mitigations": list(r.mitigations), "findings": r.findings,
                           "template_version": r.template_version, "sha256": r.sha256,
                           "created_at": r.created_at.isoformat()} for r in rows])
