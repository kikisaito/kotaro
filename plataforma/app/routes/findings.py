"""Hallazgos y re-testeo (fase 9; ADR-018; hindama RF-61 a RF-72).

    GET  /projects/<id>/findings                       200  lista con filtros (estado, severidad, módulo, operación, identidad)
    GET  /projects/<id>/findings/export                200  los mismos filtros, en Excel (sin evidencia)
    GET  /projects/<id>/findings/<fid>                 200  detalle: recomendación del catálogo, ocurrencias y eventos
    POST /projects/<id>/findings/<fid>/accept          200  riesgo aceptado o falso positivo, con justificación
    POST /projects/<id>/findings/<fid>/revert          200  deshace la aceptación (vuelve a persistent)
    GET  /projects/<id>/runs/<n>/matrix                200  identidad × operación con el veredicto de cada módulo

Los estados automáticos (new, persistent, regression, resolved) los asigna el
worker (engine/findings.py). La API solo deja aceptar y revertir, y la BD
comprueba que la transición sea válida.
"""

from __future__ import annotations

from flask import Blueprint, Response, g, jsonify, request
from sqlalchemy import text

from ..db import get_session
from ..errors import ApiError
from ..models import Project, Run
from ..reports import workbook
from ..schemas import FindingAcceptIn
from ..security.decorators import require_auth
from ..security.events import record_event
from ..validation import parse_json

bp = Blueprint("findings", __name__)

STATUSES = ("new", "persistent", "regression", "resolved", "accepted")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_LIMIT = 200
EXPORT_LIMIT = 5000

# Consultas estáticas: los filtros opcionales van como parámetros (`:x IS NULL OR ...`), sin armar SQL.
_SELECT = """
SELECT f.id, f.module, f.finding_type, f.rule, f.severity, f.title, f.status, f.dismissal_reason, f.justification,
       f.resolution_reason, f.detected_at, f.resolved_at, f.operation_id, f.identity_id,
       o.method AS op_method, o.normalized_path AS op_path, i.name AS identity_name, i.role AS identity_role,
       fr.number AS first_run, lr.number AS last_run,
       t.title AS type_title, t.owasp_category, t.cwe, t.recommendation, t.reference_links, t.gateway_mitigation,
       (SELECT count(*) FROM platform.finding_occurrences fo WHERE fo.finding_id = f.id) AS occurrences,
       count(*) OVER () AS total
  FROM platform.findings f
  JOIN platform.finding_types t ON t.code = f.finding_type
  JOIN platform.identities i ON i.id = f.identity_id
  JOIN platform.runs fr ON fr.id = f.first_run_id
  JOIN platform.runs lr ON lr.id = f.last_run_id
  LEFT JOIN platform.operations o ON o.id = f.operation_id
 WHERE f.project_id = :p
   AND (CAST(:fid AS uuid) IS NULL OR f.id = CAST(:fid AS uuid))
   AND (CAST(:status AS text[]) IS NULL OR f.status = ANY(CAST(:status AS text[])))
   AND (CAST(:severity AS text[]) IS NULL OR f.severity = ANY(CAST(:severity AS text[])))
   AND (NOT CAST(:open AS boolean) OR f.status IN ('new', 'persistent', 'regression'))
   AND (CAST(:module AS text) IS NULL OR f.module = CAST(:module AS text))
   AND (CAST(:operation_id AS text) IS NULL OR f.operation_id::text = CAST(:operation_id AS text))
   AND (CAST(:identity_id AS text) IS NULL OR f.identity_id::text = CAST(:identity_id AS text))
 ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], f.severity), f.detected_at DESC, f.id
 LIMIT :limit OFFSET :offset
"""
_NO_FILTERS = {"fid": None, "status": None, "severity": None, "open": False, "module": None, "operation_id": None,
               "identity_id": None, "limit": 1, "offset": 0}


def _project_or_404(project_id) -> Project:
    project = get_session().get(Project, project_id)   # la RLS ya filtra por dueño
    if project is None:
        raise ApiError(404)
    return project


def _out(row, detail: bool = False) -> dict:
    out = {
        "id": str(row.id), "module": row.module, "finding_type": row.finding_type, "rule": row.rule or None,
        "severity": row.severity, "title": row.title, "status": row.status,
        "operation": None if row.operation_id is None else
        {"id": str(row.operation_id), "method": row.op_method, "path": row.op_path},
        "identity": {"id": str(row.identity_id), "name": row.identity_name, "role": row.identity_role},
        "first_run": row.first_run, "last_run": row.last_run, "occurrences": row.occurrences,
        "detected_at": row.detected_at.isoformat(),
        "resolved_at": row.resolved_at.isoformat() if row.resolved_at else None,
        "resolution_reason": row.resolution_reason,
        "dismissal": None if row.dismissal_reason is None else
        {"reason": row.dismissal_reason, "justification": row.justification},
        "owasp": row.owasp_category, "cwe": row.cwe,
    }
    if detail:
        out["catalog"] = {"title": row.type_title, "recommendation": row.recommendation,
                          "references": row.reference_links, "gateway_mitigation": row.gateway_mitigation}
    return out


def _one(session, project: Project, finding_id):
    row = session.execute(text(_SELECT), {**_NO_FILTERS, "p": project.id, "fid": str(finding_id)}).first()
    if row is None:
        raise ApiError(404)
    return row


def _filters(project) -> dict:
    """Los filtros de la lista (también los usa la exportación)."""
    params = {**_NO_FILTERS, "p": project.id, "open": request.args.get("open") == "true"}
    for name, allowed in (("status", STATUSES), ("severity", SEVERITIES)):
        values = [v for v in request.args.get(name, "").split(",") if v]
        if values:
            if not set(values) <= set(allowed):
                raise ApiError(422, f"Valor no válido en {name}", code="validation_error")
            params[name] = values
    for name in ("module", "operation_id", "identity_id"):
        if request.args.get(name):
            params[name] = request.args[name][:100]
    return params


@bp.get("/projects/<uuid:project_id>/findings")
@require_auth
def list_findings(project_id):
    project, session = _project_or_404(project_id), get_session()
    params = _filters(project)
    try:
        limit = min(MAX_LIMIT, max(1, int(request.args.get("limit", 50))))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        raise ApiError(422, "limit y offset deben ser enteros", code="validation_error") from None
    rows = session.execute(text(_SELECT), {**params, "limit": limit, "offset": offset}).all()
    if rows:
        total = rows[0].total
    else:   # página fuera de rango: el total sale de la primera fila
        first = session.execute(text(_SELECT), {**params, "limit": 1, "offset": 0}).first() if offset else None
        total = first.total if first else 0
    return jsonify({"items": [_out(r) for r in rows], "total": total, "limit": limit, "offset": offset})


@bp.get("/projects/<uuid:project_id>/findings/export")
@require_auth
def export_findings(project_id):
    """Los hallazgos filtrados en Excel (hindama A4): sin evidencia, hasta EXPORT_LIMIT filas."""
    project, session = _project_or_404(project_id), get_session()
    rows = session.execute(text(_SELECT), {**_filters(project), "limit": EXPORT_LIMIT + 1, "offset": 0}).all()
    if len(rows) > EXPORT_LIMIT:
        raise ApiError(422, f"Demasiados hallazgos para exportar (máximo {EXPORT_LIMIT}); filtra más",
                       code="export_too_large")
    head = ["Severidad", "Título", "Estado", "Tipo", "Regla", "OWASP", "CWE", "Operación", "Identidad",
            "Primera ejecución", "Última ejecución", "Ocurrencias", "Detectado", "Resuelto", "Motivo", "Recomendación"]
    body = [[r.severity, r.title, r.status, r.finding_type, r.rule or "", r.owasp_category, r.cwe,
             f"{r.op_method} {r.op_path}" if r.op_method else "(API)", r.identity_name, r.first_run, r.last_run,
             r.occurrences, r.detected_at.isoformat(), r.resolved_at.isoformat() if r.resolved_at else "",
             r.resolution_reason or r.dismissal_reason or "", r.recommendation] for r in rows]
    resp = Response(workbook([("Hallazgos", [head] + body)]),
                    mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    resp.headers["Content-Disposition"] = 'attachment; filename="kotaro-hallazgos.xlsx"'
    return resp


@bp.get("/projects/<uuid:project_id>/findings/<uuid:finding_id>")
@require_auth
def get_finding(project_id, finding_id):
    project, session = _project_or_404(project_id), get_session()
    return jsonify(_detail(session, project, finding_id))


def _detail(session, project, finding_id) -> dict:
    out = _out(_one(session, project, finding_id), detail=True)
    occurrences = session.execute(text(
        "SELECT r.number AS run, fo.severity, fo.explanation, fo.evidence, fo.detected_at "
        "FROM platform.finding_occurrences fo JOIN platform.runs r ON r.id = fo.run_id "
        "WHERE fo.finding_id = :f ORDER BY fo.detected_at DESC LIMIT 20"), {"f": finding_id}).all()
    events = session.execute(text(
        "SELECT e.from_status, e.to_status, e.reason, r.number AS run, e.user_id IS NOT NULL AS by_user, "
        "e.justification, e.created_at FROM platform.finding_events e LEFT JOIN platform.runs r ON r.id = e.run_id "
        "WHERE e.finding_id = :f ORDER BY e.id"), {"f": finding_id}).all()
    out["occurrences_detail"] = [{"run": o.run, "severity": o.severity, "explanation": o.explanation,
                                  "evidence": o.evidence, "detected_at": o.detected_at.isoformat()} for o in occurrences]
    out["events"] = [{"from": e.from_status, "to": e.to_status, "reason": e.reason, "run": e.run, "by_user": e.by_user,
                      "justification": e.justification, "at": e.created_at.isoformat()} for e in events]
    return out


def _transition(project_id, finding_id, to_status: str, reason: str, values: dict, justification: str | None):
    project, session = _project_or_404(project_id), get_session()
    row = _one(session, project, finding_id)
    allowed_from = ("new", "persistent", "regression") if to_status == "accepted" else ("accepted",)
    if row.status not in allowed_from:
        raise ApiError(409, f"El hallazgo está en {row.status}: no se puede pasar a {to_status}",
                       code="invalid_transition", extra={"current_status": row.status})
    # Atómico: solo cambia si SIGUE en un estado de partida válido. Con diez peticiones a la vez, una gana
    # y las demás ven el estado nuevo (409), sin eventos duplicados.
    changed = session.execute(text(
        "UPDATE platform.findings SET status = :s, dismissal_reason = :d, justification = :j "
        "WHERE id = :f AND status = ANY(:allowed) RETURNING id"),
        {"s": to_status, "f": finding_id, "allowed": list(allowed_from), **values}).first()
    if changed is None:
        session.rollback()
        current = _one(session, project, finding_id).status
        raise ApiError(409, f"El hallazgo está en {current}: no se puede pasar a {to_status}",
                       code="invalid_transition", extra={"current_status": current})
    session.execute(text(
        "INSERT INTO platform.finding_events (project_id, finding_id, from_status, to_status, reason, user_id, justification) "
        "VALUES (:p, :f, :fr, :to, :re, :u, :j)"),
        {"p": project.id, "f": finding_id, "fr": row.status, "to": to_status, "re": reason, "u": g.current_user.id,
         "j": justification})
    record_event(session, "risk_reverted" if to_status == "persistent" else "risk_accepted", g.current_user.id,
                 project_id=project.id, finding_id=str(finding_id), reason=reason)
    session.commit()
    return jsonify(_detail(session, project, finding_id))


@bp.post("/projects/<uuid:project_id>/findings/<uuid:finding_id>/accept")
@require_auth
def accept_finding(project_id, finding_id):
    data = parse_json(FindingAcceptIn)
    reason = "accepted" if data.reason == "accepted_risk" else "false_positive"
    return _transition(project_id, finding_id, "accepted", reason,
                       {"d": data.reason, "j": data.justification.strip()}, data.justification.strip())


@bp.post("/projects/<uuid:project_id>/findings/<uuid:finding_id>/revert")
@require_auth
def revert_finding(project_id, finding_id):
    return _transition(project_id, finding_id, "persistent", "reverted", {"d": None, "j": None}, None)


@bp.get("/projects/<uuid:project_id>/runs/<int:number>/matrix")
@require_auth
def run_matrix(project_id, number):
    """La matriz identidad × operación de una ejecución (ADR-018): sale de results, sin datos extra."""
    project, session = _project_or_404(project_id), get_session()
    run = session.execute(text("SELECT id, number, status FROM platform.runs WHERE project_id = :p AND number = :n"),
                          {"p": project.id, "n": number}).first()
    if run is None:
        raise ApiError(404)
    rows = session.execute(text(
        "SELECT r.module, r.variant, r.verdict, r.expected, r.observed, r.operation_id, o.method, o.normalized_path, "
        "r.identity_id, i.name, i.role FROM platform.results r "
        "JOIN platform.identities i ON i.id = r.identity_id LEFT JOIN platform.operations o ON o.id = r.operation_id "
        "WHERE r.run_id = :r ORDER BY o.normalized_path NULLS FIRST, o.method, i.name, r.module, r.variant"),
        {"r": run.id}).all()
    identities, operations, cells = {}, {}, []
    totals = {"pass": 0, "fail": 0, "skipped": 0, "error": 0}
    for r in rows:
        identities[str(r.identity_id)] = {"id": str(r.identity_id), "name": r.name, "role": r.role}
        key = str(r.operation_id) if r.operation_id else None
        if key and key not in operations:
            operations[key] = {"id": key, "method": r.method, "path": r.normalized_path}
        totals[r.verdict] += 1
        cells.append({"operation_id": key, "identity_id": str(r.identity_id), "module": r.module,
                      "variant": r.variant or None, "verdict": r.verdict, "expected": r.expected, "observed": r.observed})
    return jsonify({"run": run.number, "status": run.status, "identities": list(identities.values()),
                    "operations": list(operations.values()), "cells": cells, "totals": totals})
