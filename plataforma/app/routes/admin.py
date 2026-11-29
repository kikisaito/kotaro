"""Panel del administrador (fase 12; hindama RF-78 a RF-86, V-33 y V-34).

    GET /admin/stats        200  métricas anónimas: actividad por día y hallazgos por módulo, OWASP y severidad
    GET /admin/audit-log    200  bitácora (paginada por id), con la IP enmascarada

Solo para un admin con el MFA activo y una sesión iniciada con el segundo
factor (require_admin). El admin no ve proyectos ni hallazgos de nadie: la
RLS se los oculta; las métricas son anónimas. La bitácora se lee con la
función platform.admin_audit_log, que repite la comprobación en la BD.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ..db import get_session
from ..errors import ApiError
from ..security.decorators import require_admin

bp = Blueprint("admin", __name__)
DAILY = ("new_users", "deleted_accounts", "projects_created", "runs_started", "runs_cancelled", "runs_failed")


def _int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(request.args.get(name, default))
    except ValueError:
        raise ApiError(422, f"{name} debe ser un entero", code="validation_error") from None
    if not low <= value <= high:
        raise ApiError(422, f"{name} debe estar entre {low} y {high}", code="validation_error")
    return value


@bp.get("/admin/stats")
@require_admin
def admin_stats():
    days = _int("days", 30, 1, 365)
    session = get_session()
    since = (datetime.now(timezone.utc) - timedelta(days=days - 1)).date()
    daily_rows = session.execute(text(
        "SELECT date, metric, value FROM platform.daily_metrics WHERE date >= :d ORDER BY date"), {"d": since}).all()
    daily: dict[str, dict] = {}
    for r in daily_rows:
        daily.setdefault(r.date.isoformat(), {m: 0 for m in DAILY})[r.metric] = r.value
    totals = {m: sum(d[m] for d in daily.values()) for m in DAILY}
    findings = session.execute(text("""
        SELECT module, owasp_category, severity, count(*) AS n, count(days_to_resolve) AS resolved,
               round(avg(days_to_resolve)::numeric, 1) AS avg_days, sum(regressions) AS regressions
          FROM platform.finding_metrics WHERE week >= date_trunc('week', CAST(:d AS date))::date
         GROUP BY module, owasp_category, severity ORDER BY module, owasp_category, severity
    """), {"d": since}).all()
    weekly = session.execute(text(
        "SELECT week, count(*) AS n FROM platform.finding_metrics WHERE week >= date_trunc('week', CAST(:d AS date))::date "
        "GROUP BY week ORDER BY week"), {"d": since}).all()
    return jsonify({
        "days": days, "since": since.isoformat(), "totals": totals,
        "daily": [{"date": d, **v} for d, v in sorted(daily.items())],
        "findings": [{"module": f.module, "owasp": f.owasp_category, "severity": f.severity, "detected": f.n,
                      "resolved": f.resolved, "avg_days_to_resolve": float(f.avg_days) if f.avg_days is not None else None,
                      "regressions": int(f.regressions or 0)} for f in findings],
        "findings_by_week": [{"week": w.week.isoformat(), "detected": w.n} for w in weekly],
    })


@bp.get("/admin/audit-log")
@require_admin
def audit_log():
    limit = _int("limit", 50, 1, 200)
    before = request.args.get("before_id")
    event_type = request.args.get("event_type") or None
    user_id = request.args.get("user_id") or None
    since = request.args.get("since") or None
    try:
        before = int(before) if before else None
        user_id = str(uuid.UUID(user_id)) if user_id else None
        since = datetime.fromisoformat(since) if since else None
    except ValueError:
        raise ApiError(422, "before_id, user_id o since no son válidos", code="validation_error") from None
    if event_type is not None and (len(event_type) > 40 or not event_type.replace("_", "").isalpha()):
        raise ApiError(422, "event_type no es válido", code="validation_error")
    session = get_session()
    try:
        rows = session.execute(text(
            "SELECT * FROM platform.admin_audit_log(:l, :b, :t, CAST(:u AS uuid), :s)"),
            {"l": limit, "b": before, "t": event_type, "u": user_id, "s": since}).all()
    except DBAPIError:
        session.rollback()
        raise ApiError(403) from None      # la BD también dice que no (no debería llegar aquí)
    items = [{"id": r.id, "created_at": r.created_at.isoformat(), "event_type": r.event_type,
              "user_id": str(r.user_id) if r.user_id else None, "project_id": str(r.project_id) if r.project_id else None,
              "ip_block": r.ip_block, "path": r.path, "detail": r.detail} for r in rows]
    return jsonify({"items": items, "next_before_id": items[-1]["id"] if len(items) == limit else None})
