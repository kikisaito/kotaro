"""Fase 9: hallazgos por huella y cobertura (ADR-018), aceptar y revertir, matriz y proyecto concluido.

Los escenarios de ADR-014 de hindama: nuevo, persistente, resuelto, regresión
y no evaluado; además, aceptado que se vuelve a detectar y operación retirada.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text

from app.engine.modules import MODULES
from app.engine.runner import Cell, CellResult, Module

from .test_runs import SPEC, Fake, _execute, _problem, _reset_fake, _empty_queue, fake, lab_app, project, settings, worker_conn  # noqa: F401


class Toggle(Module):
    """Una celda por identidad no anónima sobre GET /me; detecta o no según `mode`."""

    name = "authentication"
    mode = "detect"            # detect / pass / skip
    rules = ("",)

    def plan(self, ctx):
        op = next(o for o in ctx.operations if o.path == "/me")
        for identity in ctx.identities:
            if not identity.anonymous:
                yield Cell(self.name, op, identity, {"check": "probe"})

    def evaluate(self, ctx, cell):
        if Toggle.mode == "skip":
            return CellResult("skipped", observed="no evaluada")
        if Toggle.mode == "pass":
            return CellResult("pass", "401", "401")
        return CellResult("fail", "401", "200", [
            {"finding_type": "authentication.no_auth_required", "severity": "high", "rule": rule,
             "title": f"GET /me responde sin credenciales {rule}".strip(),
             "evidence": {"request": {"method": "GET", "path": "/me"}, "response": {"status": 200, "body": "x" * 30000}}}
            for rule in Toggle.rules])


@pytest.fixture(autouse=True)
def _toggle(monkeypatch):
    Toggle.mode, Toggle.rules = "detect", ("",)
    monkeypatch.setitem(MODULES, "authentication", Toggle())


def _new_run(api, token, pid):
    r = api.post(f"/projects/{pid}/runs", {"modules": ["authentication"]}, token=token)
    assert r.status_code == 201, r.get_json()
    return r.get_json()["number"]


def _cycle(project, worker_conn, settings, mode):
    api, token, pid = project
    Toggle.mode = mode
    number = _new_run(api, token, pid)
    _execute(worker_conn, settings, MODULES)
    return number


def _findings(project, **query):
    api, token, pid = project
    q = "&".join(f"{k}={v}" for k, v in query.items())
    return api.get(f"/projects/{pid}/findings?{q}", token=token).get_json()


def test_new_persistent_resolved_regression(project, worker_conn, settings, owner_engine):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    [f] = _findings(project)["items"]
    assert (f["status"], f["first_run"], f["last_run"], f["occurrences"]) == ("new", 1, 1, 1)
    assert f["operation"]["path"] == "/me" and f["owasp"].startswith("API2") and f["identity"]["name"] == "Ana"

    _cycle(project, worker_conn, settings, "detect")
    [f] = _findings(project)["items"]
    assert (f["status"], f["last_run"], f["occurrences"]) == ("persistent", 2, 2)

    _cycle(project, worker_conn, settings, "pass")
    [f] = _findings(project)["items"]
    assert (f["status"], f["resolution_reason"]) == ("resolved", "not_detected") and f["resolved_at"]

    _cycle(project, worker_conn, settings, "detect")
    [f] = _findings(project)["items"]
    assert (f["status"], f["resolution_reason"], f["resolved_at"]) == ("regression", None, None)

    detail = api.get(f"/projects/{pid}/findings/{f['id']}", token=token).get_json()
    assert [(e["from"], e["to"], e["reason"], e["run"]) for e in detail["events"]] == [
        (None, "new", "detected", 1), ("new", "persistent", "detected", 2),
        ("persistent", "resolved", "not_detected", 3), ("resolved", "regression", "regression", 4)]
    assert detail["catalog"]["recommendation"] and len(detail["occurrences_detail"]) == 3
    # la evidencia se guarda acotada (el cuerpo de 30 KB no entra entero)
    assert len(json.dumps(detail["occurrences_detail"][0]["evidence"])) <= 10 * 1024
    with owner_engine.connect() as c:
        m = c.execute(text("SELECT m.days_to_resolve, m.regressions FROM platform.finding_metrics m "
                           "JOIN platform.findings f ON f.metric_id = m.id WHERE f.id = :f"), {"f": f["id"]}).one()
    assert (m.days_to_resolve, m.regressions) == (0, 1)


def test_not_evaluated_keeps_its_status(project, worker_conn, settings):
    _cycle(project, worker_conn, settings, "detect")
    _cycle(project, worker_conn, settings, "skip")          # la celda no se evaluó: no se puede afirmar nada
    [f] = _findings(project)["items"]
    assert f["status"] == "new"


def test_cancelled_run_resolves_nothing(project, worker_conn, settings):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    Toggle.mode = "pass"
    number = _new_run(api, token, pid)
    api.post(f"/projects/{pid}/runs/{number}/cancel", token=token)   # cancelada en cola: no evaluó nada
    [f] = _findings(project)["items"]
    assert f["status"] == "new"


def test_rules_are_part_of_the_fingerprint(project, worker_conn, settings):
    Toggle.rules = ("zap:10021", "zap:40018")
    _cycle(project, worker_conn, settings, "detect")
    assert sorted(f["rule"] for f in _findings(project)["items"]) == ["zap:10021", "zap:40018"]


def test_accept_and_revert(project, worker_conn, settings):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    [f] = _findings(project)["items"]
    url = f"/projects/{pid}/findings/{f['id']}"
    _problem(api.post(url + "/accept", {"reason": "accepted_risk", "justification": "corto"}, token=token), 422)
    _problem(api.post(url + "/accept", {"reason": "otra", "justification": "una justificación larga"}, token=token), 422)
    _problem(api.post(url + "/revert", token=token), 409, "invalid_transition")
    r = api.post(url + "/accept", {"reason": "false_positive", "justification": "  La API exige mTLS delante  "},
                 token=token).get_json()
    assert r["status"] == "accepted" and r["dismissal"] == {"reason": "false_positive",
                                                            "justification": "La API exige mTLS delante"}
    _problem(api.post(url + "/accept", {"reason": "accepted_risk", "justification": "otra vez lo mismo"}, token=token),
             409, "invalid_transition")
    # aceptado y detectado otra vez: sigue aceptado, con su nueva ocurrencia
    _cycle(project, worker_conn, settings, "detect")
    [f] = _findings(project)["items"]
    assert (f["status"], f["last_run"], f["occurrences"]) == ("accepted", 2, 2)
    # aceptado no se resuelve solo
    _cycle(project, worker_conn, settings, "pass")
    assert _findings(project)["items"][0]["status"] == "accepted"
    r = api.post(url + "/revert", token=token).get_json()
    assert r["status"] == "persistent" and r["dismissal"] is None
    events = api.get(url, token=token).get_json()["events"]
    assert [(e["reason"], e["by_user"]) for e in events[-2:]] == [("false_positive", True), ("reverted", True)]


def test_filters_pagination_and_isolation(project, worker_conn, settings, make_account):
    api, token, pid = project
    Toggle.rules = ("a", "b", "c")
    _cycle(project, worker_conn, settings, "detect")
    assert _findings(project, status="new")["total"] == 3
    assert _findings(project, status="resolved")["total"] == 0
    assert _findings(project, open="true", severity="high")["total"] == 3
    page = _findings(project, limit=2, offset=2)
    assert (len(page["items"]), page["total"]) == (1, 3)
    _problem(api.get(f"/projects/{pid}/findings?status=raro", token=token), 422)
    other = api.token(make_account())
    _problem(api.get(f"/projects/{pid}/findings", token=other), 404)
    fid = page["items"][0]["id"]
    _problem(api.get(f"/projects/{pid}/findings/{fid}", token=other), 404)
    _problem(api.post(f"/projects/{pid}/findings/{fid}/accept",
                      {"reason": "accepted_risk", "justification": "no es mío pero lo intento"}, token=other), 404)


def test_matrix(project, worker_conn, settings):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    m = api.get(f"/projects/{pid}/runs/1/matrix", token=token).get_json()
    assert m["totals"]["fail"] == 1 and [o["path"] for o in m["operations"]] == ["/me"]
    [cell] = m["cells"]
    assert (cell["module"], cell["variant"], cell["verdict"], cell["identity_id"]) == \
        ("authentication", "probe", "fail", m["identities"][0]["id"])
    _problem(api.get(f"/projects/{pid}/runs/9/matrix", token=token), 404)


def test_project_concluded_after_resolution(project, worker_conn, settings):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    assert api.get(f"/projects/{pid}", token=token).get_json()["summary"]["concluded"] is False
    _cycle(project, worker_conn, settings, "pass")
    summary = api.get(f"/projects/{pid}", token=token).get_json()["summary"]
    assert summary["concluded"] is True and summary["open_findings"]["total"] == 0


def test_retired_operation_closes_its_findings(project, worker_conn, settings):
    api, token, pid = project
    _cycle(project, worker_conn, settings, "detect")
    spec = json.loads(SPEC)
    del spec["paths"]["/me"]
    r = api.request("POST", f"/projects/{pid}/contracts", data=json.dumps(spec).encode(),
                    content_type="application/json", token=token)
    assert r.status_code == 201, r.get_json()
    [f] = _findings(project)["items"]
    assert (f["status"], f["resolution_reason"]) == ("resolved", "operation_retired")


class FakeZap(Module):
    """Como el módulo de ZAP: una celda sin operación; la detección apunta a una operación concreta."""

    name = "zap"
    risky = False
    detect = True

    def plan(self, ctx):
        yield Cell(self.name, None, ctx.anonymous(), {"check": "scan"})

    def evaluate(self, ctx, cell):
        op = next(o for o in ctx.operations if o.path == "/me")
        if not FakeZap.detect:
            return CellResult("pass", "sin alertas", "0 alertas")
        return CellResult("fail", "sin alertas", "1 alerta", [
            {"finding_type": "zap.alert", "severity": "medium", "rule": "zap:10021", "operation_id": op.id,
             "title": "ZAP: X-Content-Type-Options Header Missing en GET /me", "evidence": {"zap": {"plugin_id": "10021"}}}])


def test_scanner_findings_are_covered_by_the_whole_scan(project, worker_conn, settings, monkeypatch):
    api, token, pid = project
    monkeypatch.setitem(MODULES, "zap", FakeZap())
    for detect in (True, False):
        FakeZap.detect = detect
        r = api.post(f"/projects/{pid}/runs", {"modules": ["zap"]}, token=token)
        assert r.status_code == 201, r.get_json()
        _execute(worker_conn, settings, MODULES)
        [f] = _findings(project, module="zap")["items"]
        if detect:
            assert (f["status"], f["rule"], f["operation"]["path"]) == ("new", "zap:10021", "/me")
    assert (f["status"], f["resolution_reason"]) == ("resolved", "not_detected")


def test_export_findings_to_excel(project, worker_conn, settings):
    import io
    import zipfile
    api, token, pid = project
    Toggle.rules = ("=cmd|' /C calc'!A0", "b")
    _cycle(project, worker_conn, settings, "detect")
    r = api.get(f"/projects/{pid}/findings/export?severity=high", token=token)
    assert r.status_code == 200 and r.mimetype.endswith("spreadsheetml.sheet")
    sheet = zipfile.ZipFile(io.BytesIO(r.data)).read("xl/worksheets/sheet1.xml").decode()
    assert sheet.count("<row ") == 3 and "<f>" not in sheet and "&apos;=cmd" not in sheet and "'=cmd" in sheet
    _problem(api.get(f"/projects/{pid}/findings/export?status=raro", token=token), 422)


def test_run_lists_resources_it_could_not_delete(project, worker_conn, settings):
    from .test_runs import Probe
    api, token, pid = project
    Fake.delete_fail = True
    r = api.post(f"/projects/{pid}/runs", {"modules": ["authentication"]}, token=token)
    assert r.status_code == 201
    _execute(worker_conn, settings, {"authentication": Probe(create=True)})
    run = api.get(f"/projects/{pid}/runs/1", token=token).get_json()
    assert run["created_resources"]["failed"] == 1
    [item] = run["created_resources"]["failed_items"]
    assert item["location"] == "/items/7" and item["operation"] == "POST /items" and item["last_error"] == "HTTP 500"


def test_a_thousand_detections_in_one_cell(project, worker_conn, settings):
    """Estrés: un escaneo con 1 000 alertas distintas en una celda, y la siguiente ejecución las resuelve todas."""
    import time as _time
    Toggle.rules = tuple(f"zap:{i}" for i in range(1000))
    started = _time.monotonic()
    _cycle(project, worker_conn, settings, "detect")
    recorded = _time.monotonic() - started
    assert _findings(project, limit=1)["total"] == 1000
    started = _time.monotonic()
    _cycle(project, worker_conn, settings, "pass")
    resolved = _time.monotonic() - started
    assert _findings(project, status="resolved", limit=1)["total"] == 1000
    assert recorded < 30 and resolved < 10, (recorded, resolved)
