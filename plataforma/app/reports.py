"""Reporte de una ejecución (fase 10; hindama RF-73 a RF-76): JSON, HTML imprimible y Excel.

El reporte es una foto de la ejecución: los hallazgos que detectó (con su
recomendación del catálogo y la evidencia de esa ejecución), los que cerró
por cobertura, la cobertura (celdas evaluadas) y qué se mitiga en el
gateway frente a qué hay que corregir en el código.

- HTML: Jinja con autoescape; nada del usuario ni de la API auditada se
  interpreta como HTML. Sin scripts ni recursos externos (CSP 'none').
- Excel: SpreadsheetML escrito a mano (sin dependencias). Todo texto va como
  cadena literal y se neutralizan los que empiezan por = + - @ (inyección de
  fórmulas, CWE-1236), por si alguien lo exporta luego a CSV.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timezone

from jinja2 import Environment, select_autoescape
from sqlalchemy import text

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ES = {"critical": "crítica", "high": "alta", "medium": "media", "low": "baja", "info": "informativa"}


def build_report(session, project, run) -> dict:
    """La foto de la ejecución `run` del proyecto. La RLS ya garantiza que es del usuario."""
    detected = session.execute(text("""
        SELECT f.id, f.module, f.finding_type, f.rule, f.status, fo.severity, f.title, f.dismissal_reason,
               o.method, o.normalized_path, i.name AS identity, t.owasp_category, t.cwe, t.title AS type_title,
               t.recommendation, t.gateway_mitigation, fo.evidence, fr.number AS first_run
          FROM platform.finding_occurrences fo
          JOIN platform.findings f ON f.id = fo.finding_id
          JOIN platform.finding_types t ON t.code = f.finding_type
          JOIN platform.identities i ON i.id = f.identity_id
          JOIN platform.runs fr ON fr.id = f.first_run_id
          LEFT JOIN platform.operations o ON o.id = f.operation_id
         WHERE fo.run_id = :r
         ORDER BY array_position(ARRAY['critical','high','medium','low','info'], fo.severity), f.title, f.id
    """), {"r": run.id}).all()
    resolved = session.execute(text("""
        SELECT f.id, f.title, f.severity, f.finding_type, e.reason
          FROM platform.finding_events e JOIN platform.findings f ON f.id = e.finding_id
         WHERE e.run_id = :r AND e.to_status = 'resolved' ORDER BY f.title
    """), {"r": run.id}).all()
    coverage = dict(session.execute(text(
        "SELECT verdict, count(*) FROM platform.results WHERE run_id = :r GROUP BY verdict"), {"r": run.id}).all())
    findings = []
    for f in detected:
        findings.append({
            "id": str(f.id), "module": f.module, "finding_type": f.finding_type, "rule": f.rule or None,
            "severity": f.severity, "title": f.title, "status": f.status, "accepted": f.dismissal_reason,
            "operation": f"{f.method} {f.normalized_path}" if f.method else None, "identity": f.identity,
            "owasp": f.owasp_category, "cwe": f.cwe, "category": f.type_title, "recommendation": f.recommendation,
            "gateway_mitigation": f.gateway_mitigation, "new_in_this_run": f.first_run == run.number,
            "evidence": f.evidence,
        })
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": {"id": str(project.id), "name": project.name, "base_url": project.base_url, "is_lab": project.is_lab},
        "run": {"number": run.number, "status": run.status, "end_reason": run.end_reason,
                "modules": run.config.get("modules", []), "limits": run.config.get("limits", {}),
                "started_at": run.started_at.isoformat() if run.started_at else None,
                "finished_at": run.finished_at.isoformat() if run.finished_at else None,
                "requests_sent": run.requests_sent},
        "summary": {"detected": len(findings), "by_severity": counts,
                    "new": sum(1 for f in findings if f["new_in_this_run"]),
                    "resolved_in_this_run": len(resolved),
                    "gateway_mitigable": sum(1 for f in findings if f["gateway_mitigation"]),
                    "code_fixes": sum(1 for f in findings if not f["gateway_mitigation"]),
                    "coverage": {v: coverage.get(v, 0) for v in ("pass", "fail", "skipped", "error")}},
        "findings": findings,
        "resolved": [{"id": str(r.id), "title": r.title, "severity": r.severity, "finding_type": r.finding_type,
                      "reason": r.reason} for r in resolved],
    }


# --- HTML imprimible ---------------------------------------------------------------------------

_ENV = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_ENV.filters["sev"] = lambda s: SEVERITY_ES.get(s, s)
_ENV.filters["pretty"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2)[:4000]

HTML_SOURCE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<title>Reporte de seguridad · {{ r.project.name }} · ejecución {{ r.run.number }}</title>
<style>
body{font:14px/1.5 system-ui,sans-serif;color:#1b1f24;max-width:960px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.6rem;margin:0}h2{margin-top:2rem;border-bottom:1px solid #ccd;padding-bottom:.2rem}
.meta{color:#555}.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:.5rem;margin:1rem 0}
.box{border:1px solid #ccd;border-radius:6px;padding:.5rem;text-align:center}.box b{display:block;font-size:1.4rem}
.f{border:1px solid #ccd;border-radius:6px;padding:.6rem .9rem;margin:.8rem 0;break-inside:avoid}
.sev{font-weight:600;text-transform:uppercase;font-size:.75rem;padding:.1rem .4rem;border-radius:4px;border:1px solid}
.critical{color:#8b0000}.high{color:#b34700}.medium{color:#8a6d00}.low{color:#1d5fa3}.info{color:#555}
pre{background:#f5f6f8;padding:.5rem;overflow-x:auto;white-space:pre-wrap;font-size:12px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd;padding:.3rem .5rem;text-align:left}
@media print{body{margin:0}.f{page-break-inside:avoid}}
</style></head><body>
<h1>Reporte de seguridad de la API</h1>
<p class="meta">{{ r.project.name }} · {{ r.project.base_url }} · ejecución {{ r.run.number }} ({{ r.run.status }}{% if r.run.end_reason %}, {{ r.run.end_reason }}{% endif %}) · generado {{ r.generated_at }}</p>
<div class="grid">{% for s, n in r.summary.by_severity.items() %}<div class="box {{ s }}"><b>{{ n }}</b>{{ s|sev }}</div>{% endfor %}</div>
<table><tr><th>Detectados</th><td>{{ r.summary.detected }} ({{ r.summary.new }} nuevos)</td>
<th>Resueltos en esta ejecución</th><td>{{ r.summary.resolved_in_this_run }}</td></tr>
<tr><th>Se mitigan en el gateway</th><td>{{ r.summary.gateway_mitigable }}</td><th>Requieren cambios en el código</th><td>{{ r.summary.code_fixes }}</td></tr>
<tr><th>Cobertura</th><td colspan="3">{% for v, n in r.summary.coverage.items() %}{{ v }}: {{ n }}{% if not loop.last %} · {% endif %}{% endfor %}</td></tr>
<tr><th>Módulos</th><td colspan="3">{{ r.run.modules|join(", ") }} · {{ r.run.requests_sent }} peticiones</td></tr></table>
<h2>Hallazgos</h2>
{% for f in r.findings %}<div class="f"><span class="sev {{ f.severity }}">{{ f.severity|sev }}</span>
<strong>{{ f.title }}</strong>{% if f.accepted %} <em>(aceptado: {{ f.accepted }})</em>{% endif %}
<div class="meta">{{ f.owasp }}{% if f.cwe %} · {{ f.cwe }}{% endif %} · {{ f.category }}{% if f.operation %} · {{ f.operation }}{% endif %} · identidad: {{ f.identity }}{% if f.rule %} · regla {{ f.rule }}{% endif %}</div>
<p><b>Recomendación.</b> {{ f.recommendation }}</p>
<p><b>{% if f.gateway_mitigation %}El paquete de protección lo mitiga ({{ f.gateway_mitigation }}).{% else %}Se corrige en el código de la API.{% endif %}</b></p>
<details><summary>Evidencia</summary><pre>{{ f.evidence|pretty }}</pre></details></div>
{% else %}<p>Esta ejecución no detectó ningún hallazgo.</p>{% endfor %}
{% if r.resolved %}<h2>Resueltos en esta ejecución</h2><ul>{% for x in r.resolved %}<li>{{ x.title }} ({{ x.reason }})</li>{% endfor %}</ul>{% endif %}
<p class="meta">Kotaro audita con permiso del dueño de la API y no la modifica. Las evidencias están enmascaradas.</p>
</body></html>"""
_HTML = _ENV.from_string(HTML_SOURCE)
# La única hoja de estilo permitida por la CSP del reporte (su hash, no 'unsafe-inline').
STYLE_HASH = "'sha256-" + base64.b64encode(hashlib.sha256(
    re.search(r"<style>(.*?)</style>", HTML_SOURCE, re.S).group(1).encode()).digest()).decode() + "'"


def render_html(report: dict) -> str:
    return _HTML.render(r=report)


# --- Excel -----------------------------------------------------------------------------------------

def escape(text: str) -> str:
    """Escapado de texto para XML (solo se escribe XML; nunca se lee)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _cell_text(value) -> str:
    s = "" if value is None else str(value)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s                     # nunca una fórmula, aunque se exporte a CSV
    return escape("".join(ch for ch in s if ch in "\t\n" or ord(ch) >= 32)[:32000])


def _sheet(rows: list[list]) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>']
    for i, row in enumerate(rows, 1):
        cells = []
        for value in row:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                cells.append(f"<c><v>{value}</v></c>")
            else:
                cells.append(f'<c t="inlineStr"><is><t xml:space="preserve">{_cell_text(value)}</t></is></c>')
        out.append(f'<row r="{i}">{"".join(cells)}</row>')
    out.append("</sheetData></worksheet>")
    return "".join(out)


def render_xlsx(report: dict) -> bytes:
    findings = [["Severidad", "Título", "Estado", "Nuevo", "OWASP", "CWE", "Operación", "Identidad", "Módulo",
                 "Tipo", "Regla", "Mitigación del gateway", "Recomendación"]]
    for f in report["findings"]:
        findings.append([SEVERITY_ES.get(f["severity"], f["severity"]), f["title"], f["status"],
                         "sí" if f["new_in_this_run"] else "no", f["owasp"], f["cwe"], f["operation"], f["identity"],
                         f["module"], f["finding_type"], f["rule"], f["gateway_mitigation"] or "código",
                         f["recommendation"]])
    s = report["summary"]
    summary = [["Proyecto", report["project"]["name"]], ["URL", report["project"]["base_url"]],
               ["Ejecución", report["run"]["number"]], ["Estado", report["run"]["status"]],
               ["Generado", report["generated_at"]], ["Detectados", s["detected"]], ["Nuevos", s["new"]],
               ["Resueltos en esta ejecución", s["resolved_in_this_run"]],
               ["Mitigables en el gateway", s["gateway_mitigable"]], ["Cambios en el código", s["code_fixes"]]]
    summary += [[f"Severidad {SEVERITY_ES[k]}", v] for k, v in s["by_severity"].items()]
    summary += [[f"Celdas {k}", v] for k, v in s["coverage"].items()]
    sheets = [("Resumen", summary), ("Hallazgos", findings),
              ("Resueltos", [["Título", "Severidad", "Motivo"]] +
               [[x["title"], SEVERITY_ES.get(x["severity"], x["severity"]), x["reason"]] for x in report["resolved"]])]
    return workbook(sheets)


def workbook(sheets: list[tuple[str, list[list]]]) -> bytes:
    """Un .xlsx mínimo con esas hojas (nombre, filas). Textos como cadenas literales, nunca fórmulas."""
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-'
                    f'officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(sheets) + 1)) + "</Types>")
    rels = ('<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>')
    wb = ('<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
          + "".join(f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>' for i, (name, _) in enumerate(sheets, 1))
          + "</sheets></workbook>")
    wb_rels = ('<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                         f'relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(sheets) + 1))
               + "</Relationships>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        for i, (_, rows) in enumerate(sheets, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", _sheet(rows))
    return buf.getvalue()
