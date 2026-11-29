"""Hallazgos: de detecciones a estados, por huella y cobertura (fase 9; ADR-018; modelo 6).

1. Al terminar cada celda (en la misma transacción que su fila de results),
   cada detección busca su huella (proyecto, módulo, tipo, regla, operación,
   identidad):
   - no existe            -> new (y su métrica anónima)
   - abierta              -> persistent
   - resolved             -> regression (y la métrica cuenta la regresión)
   - accepted             -> sigue aceptada (solo se anota la ocurrencia)
   Siempre se agrega una ocurrencia con la evidencia (ya enmascarada).
2. Al cerrar la ejecución (en la misma transacción que su estado final),
   cada hallazgo abierto que esta ejecución no detectó, pero cuya celda
   evaluó por completo (pass o fail), pasa a resolved (not_detected). Lo no
   evaluado conserva su estado: una ejecución cancelada no "resuelve" nada
   que no alcanzó a probar.

La celda que cubre un hallazgo es (módulo, operación, identidad, variante)
de la detección; para ZAP y Nuclei, la celda del escaneo entero (sin
operación), porque un escaneo cubre todas las operaciones que alcanza.
"""

from __future__ import annotations

import json
from typing import Any

from psycopg.rows import dict_row

SCANNER_MODULES = ("zap", "nuclei")
OPEN = ("new", "persistent", "regression")
EVIDENCE_LIMIT = 10 * 1024


def _trim_evidence(evidence: dict) -> dict:
    """La evidencia llega enmascarada; aquí se garantiza el tamaño (≤ 10 KB de cuerpos, ≤ 24 KB en total)."""
    raw = json.dumps(evidence, default=str)
    if len(raw) <= EVIDENCE_LIMIT:
        return evidence
    out = json.loads(raw)
    response = out.get("response") or {}
    if isinstance(response.get("body"), str):
        response["body"] = response["body"][:2048]
        response["truncated"] = True
    raw = json.dumps(out, default=str)
    if len(raw) <= EVIDENCE_LIMIT:
        return out
    return {"note": "evidencia truncada", "request": out.get("request"), "truncated": True}


def record_detections(cur, ctx, cell, result) -> None:
    """Paso 1, con el cursor de la transacción de la celda."""
    run_id, project_id = ctx.run["id"], ctx.project["id"]
    for d in result.detections:
        operation_id = d.get("operation_id") or (cell.operation.id if cell.operation else None)
        rule = str(d.get("rule") or "")[:200]
        cur.execute(
            "SELECT id, status, last_run_id FROM platform.findings WHERE project_id = %(p)s AND module = %(m)s "
            "AND finding_type = %(t)s AND rule = %(r)s AND operation_id IS NOT DISTINCT FROM %(o)s "
            "AND identity_id = %(i)s FOR UPDATE",
            {"p": project_id, "m": cell.module, "t": d["finding_type"], "r": rule, "o": operation_id,
             "i": cell.identity.id})
        row = cur.fetchone()
        if row is None:
            cur.execute(
                "INSERT INTO platform.findings (project_id, module, finding_type, rule, operation_id, identity_id, "
                "cell_variant, severity, title, first_run_id, last_run_id) VALUES (%(p)s, %(m)s, %(t)s, %(r)s, %(o)s, "
                "%(i)s, %(v)s, %(s)s, %(ti)s, %(run)s, %(run)s) RETURNING id",
                {"p": project_id, "m": cell.module, "t": d["finding_type"], "r": rule, "o": operation_id,
                 "i": cell.identity.id, "v": cell.variant, "s": d["severity"], "ti": d["title"][:200], "run": run_id})
            finding_id = cur.fetchone()["id"]
            _event(cur, project_id, finding_id, None, "new", "detected", run_id)
            _new_metric(cur, finding_id, cell.module, d["finding_type"], d["severity"])
        else:
            finding_id, status = row["id"], row["status"]
            if row["last_run_id"] == run_id:
                pass                                    # ya contada en esta ejecución
            elif status in OPEN:
                _update(cur, finding_id, "persistent", run_id, d)
                if status != "persistent":
                    _event(cur, project_id, finding_id, status, "persistent", "detected", run_id)
            elif status == "resolved":
                _update(cur, finding_id, "regression", run_id, d, clear_resolution=True)
                _event(cur, project_id, finding_id, "resolved", "regression", "regression", run_id)
                cur.execute("UPDATE platform.finding_metrics SET regressions = regressions + 1 WHERE id = "
                            "(SELECT metric_id FROM platform.findings WHERE id = %(f)s)", {"f": finding_id})
            else:                                       # accepted: sigue aceptado (modelo 4.3)
                cur.execute("UPDATE platform.findings SET last_run_id = %(r)s WHERE id = %(f)s",
                            {"r": run_id, "f": finding_id})
        cur.execute(
            "INSERT INTO platform.finding_occurrences (project_id, finding_id, run_id, severity, explanation, evidence) "
            "VALUES (%(p)s, %(f)s, %(r)s, %(s)s, %(x)s, %(e)s::jsonb) ON CONFLICT (finding_id, run_id) DO NOTHING",
            {"p": project_id, "f": finding_id, "r": run_id, "s": d["severity"], "x": (result.observed or "")[:2000] or None,
             "e": json.dumps(_trim_evidence(d.get("evidence") or {}), default=str)})


def _update(cur, finding_id, status, run_id, d, clear_resolution=False) -> None:
    extra = ", resolution_reason = NULL, resolved_at = NULL" if clear_resolution else ""
    cur.execute(f"UPDATE platform.findings SET status = %(s)s, last_run_id = %(r)s, severity = %(sev)s, "  # nosec B608
                f"title = %(t)s{extra} WHERE id = %(f)s",
                {"s": status, "r": run_id, "sev": d["severity"], "t": d["title"][:200], "f": finding_id})


def _event(cur, project_id, finding_id, from_status, to_status, reason, run_id) -> None:
    cur.execute("INSERT INTO platform.finding_events (project_id, finding_id, from_status, to_status, reason, run_id) "
                "VALUES (%(p)s, %(f)s, %(fr)s, %(to)s, %(re)s, %(r)s)",
                {"p": project_id, "f": finding_id, "fr": from_status, "to": to_status, "re": reason, "r": run_id})


def _new_metric(cur, finding_id, module, finding_type, severity) -> None:
    """Métrica anónima (sin proyecto ni usuario): semana, módulo, OWASP, CWE y severidad."""
    cur.execute(
        "INSERT INTO platform.finding_metrics (week, module, owasp_category, cwe, severity) "
        "SELECT date_trunc('week', now())::date, %(m)s, owasp_category, cwe, %(s)s FROM platform.finding_types "
        "WHERE code = %(t)s RETURNING id", {"m": module, "s": severity, "t": finding_type})
    metric = cur.fetchone()
    if metric:
        cur.execute("UPDATE platform.findings SET metric_id = %(m)s WHERE id = %(f)s",
                    {"m": metric["id"], "f": finding_id})


# Cierre de la ejecución ------------------------------------------------------------------------

RESOLVE_SQL = """
WITH covered AS (
    SELECT f.id, f.status, f.metric_id, f.detected_at
      FROM platform.findings f
     WHERE f.project_id = %(p)s
       AND f.status IN ('new', 'persistent', 'regression')
       AND f.last_run_id <> %(r)s
       AND EXISTS (
           SELECT 1 FROM platform.results r
            WHERE r.run_id = %(r)s AND r.module = f.module AND r.identity_id = f.identity_id
              AND r.verdict IN ('pass', 'fail')
              AND (  (f.module IN ('zap', 'nuclei') AND r.operation_id IS NULL)
                  OR (f.module NOT IN ('zap', 'nuclei') AND r.operation_id IS NOT DISTINCT FROM f.operation_id
                      AND r.variant = f.cell_variant)))
       FOR UPDATE OF f
), resolved AS (
    UPDATE platform.findings f SET status = 'resolved', resolution_reason = 'not_detected', resolved_at = now()
      FROM covered c WHERE f.id = c.id
    RETURNING f.id, c.status AS from_status, f.metric_id, f.detected_at
), events AS (
    INSERT INTO platform.finding_events (project_id, finding_id, from_status, to_status, reason, run_id)
    SELECT %(p)s, id, from_status, 'resolved', 'not_detected', %(r)s FROM resolved
), metrics AS (
    UPDATE platform.finding_metrics m
       SET days_to_resolve = GREATEST(0, (now()::date - r.detected_at::date))
      FROM resolved r WHERE m.id = r.metric_id AND m.days_to_resolve IS NULL
)
SELECT count(*) AS n FROM resolved
"""


def resolve_not_detected(cur, project_id, run_id) -> int:
    """Paso 2, con el cursor de la transacción que cierra la ejecución."""
    cur.execute(RESOLVE_SQL, {"p": project_id, "r": run_id})
    return cur.fetchone()["n"]


def cursor(conn) -> Any:
    return conn.cursor(row_factory=dict_row)
