"""Ejecuciones (fase 6; ADR-017; hindama RF-44 a RF-53).

    POST /projects/<id>/runs                      201  encola una ejecución (módulos, límites, confirmación de riesgo)
    GET  /projects/<id>/runs                      200  historial
    GET  /projects/<id>/runs/<n>                  200  una ejecución con su progreso
    GET  /projects/<id>/runs/<n>/events           200  progreso en vivo (text/event-stream)
    POST /projects/<id>/runs/<n>/cancel           200  cancela (en cola: al instante; en curso: el worker para en < 5 s)
    POST /projects/<id>/runs/<n>/repeat           201  la misma configuración otra vez (RF-71)

La API solo encola: el worker (app/worker.py) ejecuta. Una ejecución activa
por proyecto: lo garantiza la BD (índice único parcial).
"""

from __future__ import annotations

import json
import threading
import time

from flask import Blueprint, Response, current_app, g, jsonify, stream_with_context
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.exc import IntegrityError

from ..db import get_session
from ..engine.modules import MODULES
from ..errors import ApiError
from ..models import ContractVersion, DailyMetric, Project, Run
from ..schemas import RunIn
from ..security.decorators import require_auth
from ..security.events import record_event
from ..validation import parse_json

bp = Blueprint("runs", __name__)
SSE_MAX_SECONDS = 300      # el cliente reconecta; así una conexión no ocupa un hilo para siempre
SSE_POLL_SECONDS = 1.0
SSE_MAX_STREAMS = 4            # de los 8 hilos de Gunicorn: siempre quedan hilos para el resto de la API
SSE_MAX_STREAMS_PER_USER = 2


def _project_or_404(project_id) -> Project:
    project = get_session().get(Project, project_id)
    if project is None:
        raise ApiError(404)
    return project


def _run_or_404(project: Project, number: int) -> Run:
    run = get_session().scalar(select(Run).where(Run.project_id == project.id, Run.number == number))
    if run is None:
        raise ApiError(404)
    return run


def _out(run: Run) -> dict:
    planned, done = run.cells_planned or 0, run.cells_evaluated or 0
    return {
        "number": run.number, "status": run.status, "end_reason": run.end_reason, "config": run.config,
        "created_at": run.created_at.isoformat(),
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "cancel_requested": run.cancel_requested_at is not None,
        "progress": {"requests_sent": run.requests_sent, "current_module": run.current_module,
                     "cells_planned": planned, "cells_evaluated": done,
                     "percent": round(100 * done / planned) if planned else (100 if run.finished_at else 0)},
        "repeat_of": None,
    }


def _bump(session, metric: str) -> None:
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    stmt = pg_insert(DailyMetric).values(date=func.current_date(), metric=metric, value=1)
    session.execute(stmt.on_conflict_do_update(index_elements=["date", "metric"],
                                               set_={"value": DailyMetric.value + 1}))


def _enqueue(project: Project, config: dict, source_run_id=None) -> Run:
    session = get_session()
    if project.verification_status != "verified":
        raise ApiError(409, "Verifica la propiedad de la API antes de ejecutar pruebas", code="project_not_verified")
    contract = session.scalar(select(ContractVersion.id).where(ContractVersion.project_id == project.id)
                              .order_by(ContractVersion.number.desc()).limit(1))
    try:
        run_id = session.execute(insert(Run).values(
            project_id=project.id, contract_version_id=contract, source_run_id=source_run_id,
            created_by=g.current_user.id, config=config).returning(Run.id)).scalar_one()
        record_event(session, "run_started", g.current_user.id, project_id=project.id, host=project.host,
                     modules=config["modules"], limits=config["limits"])
        _bump(session, "runs_started")
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "Ya hay una ejecución activa en este proyecto", code="run_active") from None
    return session.get(Run, run_id)


@bp.post("/projects/<uuid:project_id>/runs")
@require_auth
def create_run(project_id):
    data = parse_json(RunIn)
    project = _project_or_404(project_id)
    unknown = [m for m in data.modules if m not in MODULES]
    if unknown:
        raise ApiError(422, "Módulos no disponibles", code="unknown_modules", extra={"modules": unknown,
                                                                                    "available": sorted(MODULES)})
    risky = [m for m in data.modules if MODULES[m].risky]
    if risky and not data.confirm_risk:
        # RF-46: los módulos de riesgo medio y alto exigen confirmarlo en cada ejecución.
        raise ApiError(422, "Estos módulos pueden afectar a la API: confirma el riesgo", code="risk_confirmation_required",
                       extra={"modules": risky})
    config = {"modules": list(dict.fromkeys(data.modules)), "limits": data.limits.model_dump(),
              "confirmed_risk": bool(risky)}
    return jsonify(_out(_enqueue(project, config))), 201


@bp.get("/projects/<uuid:project_id>/runs")
@require_auth
def list_runs(project_id):
    project, session = _project_or_404(project_id), get_session()
    runs = session.scalars(select(Run).where(Run.project_id == project.id).order_by(Run.number.desc()).limit(100)).all()
    return jsonify(items=[_out(r) for r in runs], available_modules=[
        {"name": m.name, "risky": m.risky} for m in MODULES.values()])


@bp.get("/projects/<uuid:project_id>/runs/<int:number>")
@require_auth
def get_run(project_id, number):
    run = _run_or_404(_project_or_404(project_id), number)
    out = _out(run)
    # Lo que el motor creó en la API y no pudo borrar: el usuario debe borrarlo a mano (RN-06).
    rows = get_session().execute(text(
        "SELECT status, count(*) AS n FROM platform.created_resources WHERE run_id = :r GROUP BY status"),
        {"r": run.id}).all()
    failed = get_session().execute(text(
        "SELECT cr.location, cr.last_error, o.method, o.normalized_path FROM platform.created_resources cr "
        "JOIN platform.operations o ON o.id = cr.operation_id WHERE cr.run_id = :r AND cr.status = 'failed' "
        "ORDER BY cr.location LIMIT 100"), {"r": run.id}).all()
    out["created_resources"] = {**{s: 0 for s in ("pending", "deleted", "failed")}, **{r.status: r.n for r in rows},
                                "failed_items": [{"location": f.location, "last_error": f.last_error,
                                                  "operation": f"{f.method} {f.normalized_path}"} for f in failed]}
    return jsonify(out)


@bp.post("/projects/<uuid:project_id>/runs/<int:number>/cancel")
@require_auth
def cancel_run(project_id, number):
    project, session = _project_or_404(project_id), get_session()
    run = _run_or_404(project, number)
    if run.status == "queued":
        session.execute(update(Run).where(Run.id == run.id, Run.status == "queued").values(
            status="cancelled", end_reason="cancelled_by_user", finished_at=func.now(), cancel_requested_at=func.now()))
        _bump(session, "runs_cancelled")
    elif run.status == "running":
        session.execute(update(Run).where(Run.id == run.id).values(cancel_requested_at=func.now()))
    else:
        raise ApiError(409, "La ejecución ya terminó", code="run_finished")
    record_event(session, "run_cancelled", g.current_user.id, project_id=project.id, host=project.host, run=number)
    session.commit()
    session.refresh(run)
    return jsonify(_out(run))


@bp.post("/projects/<uuid:project_id>/runs/<int:number>/repeat")
@require_auth
def repeat_run(project_id, number):
    project = _project_or_404(project_id)
    source = _run_or_404(project, number)
    missing = [m for m in source.config.get("modules", []) if m not in MODULES]
    if missing:
        raise ApiError(409, "Algún módulo de esa ejecución ya no está disponible", code="unknown_modules",
                       extra={"modules": missing})
    run = _enqueue(project, source.config, source_run_id=source.id)
    return jsonify(_out(run) | {"repeat_of": number}), 201


@bp.get("/projects/<uuid:project_id>/runs/<int:number>/events")
@require_auth
def run_events(project_id, number):
    project = _project_or_404(project_id)
    run_id = _run_or_404(project, number).id
    user_id = g.current_user.id
    _acquire_stream(user_id)
    # La sesión de la petición se suelta YA: el stream dura minutos y no debe retener una conexión
    # del pool (con unos pocos streams abiertos, el resto de la API se quedaba sin conexiones).
    get_session().close()
    maker = current_app.extensions["kotaro.sessionmaker"]

    def stream():
        try:
            deadline = time.monotonic() + SSE_MAX_SECONDS
            last = None
            while time.monotonic() < deadline:
                with maker() as session:          # una sesión corta por consulta (fija la RLS al empezar)
                    run = session.get(Run, run_id)
                    snapshot = _out(run)
                    session.rollback()
                if snapshot != last:
                    yield f"event: progress\ndata: {json.dumps(snapshot)}\n\n"
                    last = snapshot
                if snapshot["status"] in ("completed", "cancelled", "failed"):
                    yield f"event: end\ndata: {json.dumps(snapshot)}\n\n"
                    return
                yield ": latido\n\n"
                time.sleep(SSE_POLL_SECONDS)
            yield "event: reconnect\ndata: {}\n\n"
        finally:
            _release_stream(user_id)            # también si el cliente se va (GeneratorExit)

    return Response(stream_with_context(stream()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


# Límite de streams simultáneos: cada uno ocupa un hilo de Gunicorn (8) durante minutos.
_streams_lock = threading.Lock()
_streams: dict = {"total": 0, "by_user": {}}


def _limits() -> tuple[int, int]:
    return (int(current_app.config.get("SSE_MAX_STREAMS", SSE_MAX_STREAMS)),
            int(current_app.config.get("SSE_MAX_STREAMS_PER_USER", SSE_MAX_STREAMS_PER_USER)))


def _acquire_stream(user_id) -> None:
    total_max, user_max = _limits()
    with _streams_lock:
        mine = _streams["by_user"].get(user_id, 0)
        if _streams["total"] >= total_max or mine >= user_max:
            raise ApiError(429, "Demasiadas conexiones de progreso abiertas: usa GET /runs/{n} mientras tanto",
                           code="too_many_streams", headers={"Retry-After": "5"})
        _streams["total"] += 1
        _streams["by_user"][user_id] = mine + 1


def _release_stream(user_id) -> None:
    with _streams_lock:
        _streams["total"] = max(0, _streams["total"] - 1)
        left = _streams["by_user"].get(user_id, 1) - 1
        if left > 0:
            _streams["by_user"][user_id] = left
        else:
            _streams["by_user"].pop(user_id, None)
