"""Fase 10: reporte (JSON, HTML imprimible, Excel) y paquete de protección (ADR-019)."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile

import pytest

from app import protection
from app.engine.modules import MODULES
from app.engine.runner import Cell, CellResult, Module

from .test_runs import _execute, _problem, _reset_fake, _empty_queue, fake, lab_app, project, settings, worker_conn  # noqa: F401

EVIL = "<script>alert(1)</script>"


class Mixed(Module):
    """Detecta una falla de gateway (cabeceras) y una de código (BOLA, con un título hostil)."""

    name = "configuration"

    def plan(self, ctx):
        yield Cell(self.name, None, ctx.anonymous(), {"check": "headers"})

    def evaluate(self, ctx, cell):
        return CellResult("fail", "cabeceras", "faltan", [
            {"finding_type": "configuration.missing_header.csp", "severity": "low", "title": "Falta la cabecera csp",
             "evidence": {"response": {"status": 200, "body": "=HYPERLINK(\"http://x\")"}}},
            {"finding_type": "configuration.verbose_errors", "severity": "medium", "title": f"=cmd|' /C calc'!A0 {EVIL}",
             "evidence": {"response": {"status": 500, "body": EVIL}}},
        ])


@pytest.fixture(autouse=True)
def _mixed(monkeypatch):
    monkeypatch.setitem(MODULES, "configuration", Mixed())


def _completed_run(project, worker_conn, settings):
    api, token, pid = project
    r = api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)
    assert r.status_code == 201, r.get_json()
    _execute(worker_conn, settings, MODULES)
    return api, token, pid


def test_report_needs_a_finished_run(project):
    api, token, pid = project
    api.post(f"/projects/{pid}/runs", {"modules": ["configuration"]}, token=token)
    _problem(api.get(f"/projects/{pid}/runs/1/report", token=token), 409, "run_not_finished")
    _problem(api.post(f"/projects/{pid}/runs/1/protection-package", token=token), 409, "run_not_completed")
    _problem(api.get(f"/projects/{pid}/runs/7/report", token=token), 404)


def test_json_report(project, worker_conn, settings):
    api, token, pid = _completed_run(project, worker_conn, settings)
    r = api.get(f"/projects/{pid}/runs/1/report", token=token).get_json()
    assert r["run"]["number"] == 1 and r["summary"]["detected"] == 2 and r["summary"]["new"] == 2
    assert r["summary"]["by_severity"]["medium"] == 1 and r["summary"]["gateway_mitigable"] == 2
    f = next(x for x in r["findings"] if x["finding_type"] == "configuration.verbose_errors")
    assert f["recommendation"] and f["gateway_mitigation"] == "generic_errors" and f["owasp"].startswith("API8")
    _problem(api.get(f"/projects/{pid}/runs/1/report?format=pdf", token=token), 422)


def test_html_report_is_escaped_and_locked_down(project, worker_conn, settings):
    api, token, pid = _completed_run(project, worker_conn, settings)
    r = api.get(f"/projects/{pid}/runs/1/report?format=html", token=token)
    body = r.get_data(as_text=True)
    assert r.mimetype == "text/html" and "<script>" not in body and "&lt;script&gt;" in body
    csp = r.headers["Content-Security-Policy"]
    assert "script-src" not in csp and "default-src 'none'" in csp and re.search(r"style-src 'sha256-[A-Za-z0-9+/=]+'", csp)
    # el hash autoriza exactamente la hoja de estilo del reporte
    style = re.search(r"<style>(.*?)</style>", body, re.S).group(1)
    import base64
    assert base64.b64encode(hashlib.sha256(style.encode()).digest()).decode() in csp


def test_xlsx_report_neutralizes_formulas(project, worker_conn, settings):
    api, token, pid = _completed_run(project, worker_conn, settings)
    r = api.get(f"/projects/{pid}/runs/1/report?format=xlsx", token=token)
    assert r.mimetype.endswith("spreadsheetml.sheet") and "attachment" in r.headers["Content-Disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.data))
    assert {"xl/workbook.xml", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"} <= set(z.namelist())
    sheet = z.read("xl/worksheets/sheet2.xml").decode()
    assert "<f>" not in sheet                                  # ninguna fórmula
    assert "&apos;=cmd" in sheet or "'=cmd" in sheet           # el = inicial queda neutralizado
    assert "<script>" not in sheet and "&lt;script&gt;" in sheet


def test_protection_package(project, worker_conn, settings, owner_engine):
    api, token, pid = _completed_run(project, worker_conn, settings)
    r = api.post(f"/projects/{pid}/runs/1/protection-package", token=token)
    assert r.status_code == 201 and r.mimetype == "application/zip"
    assert hashlib.sha256(r.data).hexdigest() == r.headers["X-Package-SHA256"]
    z = zipfile.ZipFile(io.BytesIO(r.data))
    assert set(z.namelist()) >= {"nginx.conf", "docker-compose.yml", "LEEME.md", "siem/vector.yaml", "siem/rules.yaml"}
    conf = z.read("nginx.conf").decode()
    # solo las mitigaciones de sus hallazgos: cabeceras y errores genéricos, no límites ni CORS
    assert "Content-Security-Policy" in conf and "proxy_intercept_errors on" in conf
    assert "limit_req_zone" not in conf and "Access-Control-Allow-Origin" not in conf
    assert "<script>" not in conf
    listed = api.get(f"/projects/{pid}/protection-packages", token=token).get_json()["items"]
    assert listed[0]["sha256"] == r.headers["X-Package-SHA256"] and listed[0]["findings"] == 2
    assert sorted(listed[0]["mitigations"]) == ["generic_errors", "security_headers"]
    # determinista: la misma ejecución da el mismo paquete
    again = api.post(f"/projects/{pid}/runs/1/protection-package", token=token)
    assert again.headers["X-Package-SHA256"] == r.headers["X-Package-SHA256"]


def test_foreign_reports_are_404(project, worker_conn, settings, make_account):
    api, token, pid = _completed_run(project, worker_conn, settings)
    other = api.token(make_account())
    _problem(api.get(f"/projects/{pid}/runs/1/report", token=other), 404)
    _problem(api.post(f"/projects/{pid}/runs/1/protection-package", token=other), 404)
    _problem(api.get(f"/projects/{pid}/protection-packages", token=other), 404)


# --- Generador del paquete --------------------------------------------------------------------

def _inp(**kw):
    base = {"project_name": "Mi API", "base_url": "https://api.example.com", "run_number": 3, "findings": [],
            "login_paths": []}
    return protection.PackageInput(**{**base, **kw})


def _f(mitigation, module="configuration", title="t"):
    return {"id": "00000000-0000-0000-0000-000000000001", "module": module, "finding_type": f"{module}.x",
            "severity": "high", "title": title, "mitigation": mitigation}


@pytest.mark.parametrize("url", ["ftp://api.example.com", "https://user:pw@api.example.com", "https://api.exa mple.com",
                                 "https://api.example.com/a;b", "https://api.example.com/$host"])
def test_package_rejects_unsafe_targets(url):
    with pytest.raises(protection.PackageError):
        protection.build(_inp(base_url=url))


def test_package_mitigations_follow_findings():
    every = [_f(m) for m in protection.ALL_MITIGATIONS]
    p = protection.build(_inp(findings=every + [_f(None, "object_access", "BOLA en /books")],
                              login_paths=["/users/v1/login", "/x;return 200", "/a b"]))
    z = zipfile.ZipFile(io.BytesIO(p.data))
    conf, readme = z.read("nginx.conf").decode(), z.read("LEEME.md").decode()
    assert p.mitigations == sorted(protection.ALL_MITIGATIONS)
    for needle in ("Strict-Transport-Security", "server_tokens off", "client_max_body_size", "zone=api", "zone=login",
                   "proxy_hide_header Access-Control-Allow-Origin", "error_page 497", "proxy_ssl_verify on"):
        assert needle in conf, needle
    assert "location = /users/v1/login" in conf and "return 200" not in conf.split("location @")[0].split("location / {")[0] \
        .replace("location = /users/v1/login", "")
    assert "/a b" not in conf
    assert "BOLA en /books" in readme and "Qué NO cubre" in readme and "filtra por dueño" in readme
    # sin hallazgos de gateway: solo registro al SIEM, y el LEEME lo dice
    bare = zipfile.ZipFile(io.BytesIO(protection.build(_inp()).data))
    assert "add_header" not in bare.read("nginx.conf").decode()
    assert "solo envía sus registros al SIEM" in bare.read("LEEME.md").decode()


def test_project_name_cannot_break_out_of_comments():
    p = protection.build(_inp(project_name="x\n}\nserver { listen 80; }"))
    conf = zipfile.ZipFile(io.BytesIO(p.data)).read("nginx.conf").decode()
    # el nombre solo aparece en un comentario, en una línea y sin llaves ni punto y coma
    assert "{ listen 80" not in conf and conf.count("server {") == 1 and "listen 80;" not in conf


def test_package_is_deterministic():
    a = protection.build(_inp(findings=[_f("hsts")]))
    b = protection.build(_inp(findings=[_f("hsts")]))
    assert a.sha256 == b.sha256 and a.data == b.data
