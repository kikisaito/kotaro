"""Validación de la plataforma contra el laboratorio (fase 11).

Audita VAmPI y la API endurecida con los módulos propios, DOS veces cada una,
por la API pública de la plataforma (como lo haría un usuario), y mide:

- detección en VAmPI: fallas esperadas (scripts/plataforma/lab-expected.json)
  encontradas / esperadas, en la primera ejecución;
- falsos positivos en la endurecida: hallazgos críticos o altos (debe haber 0);
- estabilidad: las dos ejecuciones seguidas detectan exactamente lo mismo.

Escribe audits/plataforma/validacion.json y validacion.md y termina con
código 1 si no se cumplen los umbrales. Solo biblioteca estándar.

Requiere el laboratorio y la plataforma en modo laboratorio:
    docker compose -f vulnerable/docker-compose.yml up -d
    docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build --wait
    python scripts/plataforma/validate-lab.py
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = json.loads((ROOT / "scripts/plataforma/lab-expected.json").read_text(encoding="utf-8"))
MODULES = ["configuration", "authentication", "object_access", "function_access", "properties", "sql_injection",
           "resource_consumption"]
LOGIN_WINDOW_SECONDS = 65
CTX = ssl._create_unverified_context()  # nosec B323 - certificados autofirmados del laboratorio local


class Client:
    def __init__(self, base: str):
        self.base, self.token = base.rstrip("/"), None

    def call(self, method, path, body=None, raw=None, ctype="application/json", base=None, token=True, retries=6):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        for attempt in range(retries):
            req = urllib.request.Request((base or self.base) + path, data=data, method=method)
            if data is not None:
                req.add_header("Content-Type", ctype)
            if token and self.token:
                req.add_header("Authorization", f"Bearer {self.token}")
            try:
                with urllib.request.urlopen(req, context=CTX, timeout=60) as r:  # nosec B310 - URLs del laboratorio
                    content = r.read()
                    return r.status, json.loads(content) if content else None
            except urllib.error.HTTPError as e:
                payload = e.read()
                if e.code == 429 and attempt < retries - 1:
                    time.sleep(10)     # el límite de la propia plataforma (o del destino): se espera y se reintenta
                    continue
                try:
                    return e.code, json.loads(payload or b"null")
                except ValueError:
                    return e.code, None
        return 429, None


def must(result, *ok):
    status, body = result
    if status not in (ok or (200, 201, 204)):
        raise SystemExit(f"Respuesta inesperada {status}: {body}")
    return body


def targets(args, c: Client):
    """Usuarios y recursos de cada destino. VAmPI: sus datos de ejemplo; la endurecida: dos usuarios nuevos."""
    def get(url):
        for attempt in range(4):
            try:
                return urllib.request.urlopen(url, timeout=30).read()  # nosec B310 - VAmPI del laboratorio
            except OSError:
                if attempt == 3:
                    raise
                time.sleep(5)

    get(f"{args.vampi_direct}/createdb")
    books = json.loads(get(f"{args.vampi_direct}/books/v1"))["Books"]
    owned = {b["user"]: b["book_title"] for b in books}
    vampi = [("name1", "pass1", owned["name1"]), ("name2", "pass2", owned["name2"])]
    hardened = []
    for i in (1, 2):
        user, pw = f"val{i}{uuid.uuid4().hex[:6]}", f"Kotaro-Val-{uuid.uuid4().hex[:10]}!"
        must(c.call("POST", "/users/v1/register", {"username": user, "email": f"{user}@example.com", "password": pw},
                    base=args.hardened_direct, token=False), 200, 201)
        tok = must(c.call("POST", "/users/v1/login", {"username": user, "password": pw}, base=args.hardened_direct,
                          token=False))["auth_token"]
        title = f"libro-{user}"
        req = urllib.request.Request(f"{args.hardened_direct}/books/v1", method="POST",
                                     data=json.dumps({"book_title": title, "secret": "secreto de validación"}).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
        urllib.request.urlopen(req, context=CTX, timeout=15).read()  # nosec B310
        hardened.append((user, pw, title))
    return [("vampi", "VAmPI (vulnerable)", "http://vampi-vulnerable:5000", ROOT / "docs/openapi-vampi.yml", vampi),
            ("hardened", "API endurecida", "https://nginx:8443", ROOT / "docs/openapi-hardened.yml", hardened)]


def audit(c: Client, key, name, url, spec, users) -> dict:
    pid = must(c.call("POST", "/projects", {"name": f"Validación {name}", "base_url": url}))["id"]
    must(c.call("POST", f"/projects/{pid}/contracts", raw=spec.read_bytes(), ctype="application/yaml"))
    must(c.call("POST", f"/projects/{pid}/verification/check", {"method": "lab"}))
    ops = {f"{o['method']} {o['path']}": o["id"] for o in must(c.call("GET", f"/projects/{pid}/operations"))["items"]}
    for op, policy in EXPECTED["policies"].items():
        if op in ops:
            body = {"policy": policy, **({"owner_field": "username"} if policy.startswith("owner") else {})}
            must(c.call("PATCH", f"/projects/{pid}/operations/{ops[op]}", body))
    for op, rtype, param in (("GET /books/v1/{book_title}", "books", "book_title"),
                             ("GET /users/v1/{username}", "users", "username"),
                             ("DELETE /users/v1/{username}", "users", "username")):
        if op in ops:
            must(c.call("PATCH", f"/projects/{pid}/operations/{ops[op]}",
                        {"resource_parameters": [{"name": param, "type": rtype}]}))
    for i, (user, pw, title) in enumerate(users, 1):
        ident = must(c.call("POST", f"/projects/{pid}/identities", {
            "name": f"Usuario {i}", "role": "user", "auth_type": "login",
            "login_operation_id": ops["POST /users/v1/login"], "credential": {"username": user, "password": pw}}))
        for rtype, value in (("books", title), ("users", user)):
            must(c.call("POST", f"/projects/{pid}/resources", {"identity_id": ident["id"], "resource_type": rtype,
                                                                "value": value}))
    runs = []
    for n in range(2):
        if n:
            # La endurecida limita el login a 5/min por IP y las pruebas de login de la ejecución 1 lo
            # agotan: sin esta pausa, la 2 mediría la protección de la API contra el propio auditor.
            time.sleep(LOGIN_WINDOW_SECONDS)
        run = must(c.call("POST", f"/projects/{pid}/runs", {"modules": MODULES, "confirm_risk": True,
                                                             "limits": {"rps": 20, "max_minutes": 10}}))
        started = time.time()
        while run["status"] not in ("completed", "cancelled", "failed"):
            time.sleep(1)
            run = must(c.call("GET", f"/projects/{pid}/runs/{run['number']}"))
        report = must(c.call("GET", f"/projects/{pid}/runs/{run['number']}/report"))
        matrix = must(c.call("GET", f"/projects/{pid}/runs/{run['number']}/matrix"))
        paths = {o["id"]: f"{o['method']} {o['path']}" for o in matrix["operations"]}
        names = {i["id"]: i["name"] for i in matrix["identities"]}
        runs.append({"number": run["number"], "status": run["status"], "end_reason": run["end_reason"],
                     "seconds": round(time.time() - started), "requests": run["progress"]["requests_sent"],
                     "coverage": report["summary"]["coverage"],
                     "not_evaluated": sorted(f"{x['module']}/{x['variant'] or '-'} {paths.get(x['operation_id'], '(API)')} "
                                             f"· {names[x['identity_id']]}: {x['observed']}"
                                             for x in matrix["cells"] if x["verdict"] in ("skipped", "error")),
                     "detected": sorted({(f["finding_type"], f["operation"], f["identity"], f["severity"])
                                         for f in report["findings"]})})
    return {"key": key, "name": name, "project_id": pid, "runs": runs}


def evaluate(results: dict) -> dict:
    vampi, hardened = results["vampi"], results["hardened"]
    first = vampi["runs"][0]["detected"]
    matches = []
    for exp in EXPECTED["vampi"]["covered"]:
        hit = any(t == exp["finding_type"] and (exp["operation"] is None or op == exp["operation"]) for t, op, _, _ in first)
        matches.append({**exp, "detected": hit})
    detection = sum(m["detected"] for m in matches) / len(matches)
    fp = sorted({(t, op, sev) for run in hardened["runs"] for t, op, _, sev in run["detected"] if sev in ("critical", "high")})
    # Estable = mismo resultado Y misma cobertura (lo evaluado): si la segunda evalúa menos, no se compara lo mismo.
    stable = {k: results[k]["runs"][0]["detected"] == results[k]["runs"][1]["detected"]
              and results[k]["runs"][0]["coverage"] == results[k]["runs"][1]["coverage"] for k in ("vampi", "hardened")}
    completed = all(r["status"] == "completed" for k in ("vampi", "hardened") for r in results[k]["runs"])
    th = EXPECTED["thresholds"]
    ok = detection >= th["detection"] and len(fp) <= th["hardened_critical_or_high"] and all(stable.values()) and completed
    return {"ok": ok, "detection": round(detection, 3), "expected": matches, "hardened_high_or_critical": fp,
            "stable": stable, "completed": completed, "out_of_scope": EXPECTED["vampi"]["out_of_scope"]}


def markdown(results: dict, ev: dict) -> str:
    lines = ["# Validación de Kotaro contra el laboratorio", "",
             f"Resultado: **{'cumple' if ev['ok'] else 'NO cumple'}** los criterios de la fase 11.", "",
             "| Criterio | Umbral | Obtenido |", "|---|---|---|",
             f"| Detección en VAmPI | ≥ {EXPECTED['thresholds']['detection']:.0%} | {ev['detection']:.1%} "
             f"({sum(m['detected'] for m in ev['expected'])}/{len(ev['expected'])}) |",
             f"| Críticos o altos en la endurecida | 0 | {len(ev['hardened_high_or_critical'])} |",
             f"| Dos ejecuciones seguidas, mismo resultado y cobertura | sí | VAmPI: {'sí' if ev['stable']['vampi'] else 'no'}, "
             f"endurecida: {'sí' if ev['stable']['hardened'] else 'no'} |", "",
             "## Fallas esperadas en VAmPI", "", "| | Tipo | Operación | Origen |", "|---|---|---|---|"]
    for m in ev["expected"]:
        lines.append(f"| {'✅' if m['detected'] else '❌'} | `{m['finding_type']}` | {m['operation'] or '(API)'} | {m['source']} |")
    lines += ["", "Fuera del alcance a propósito:", ""] + [f"- {x['source']}: {x['reason']}." for x in ev["out_of_scope"]]
    for key in ("vampi", "hardened"):
        r = results[key]
        lines += ["", f"## {r['name']}", "", "| Ejecución | Estado | Segundos | Peticiones | Celdas pass/fail/skipped/error | Hallazgos |",
                  "|---|---|---|---|---|---|"]
        for run in r["runs"]:
            cov = run["coverage"]
            lines.append(f"| {run['number']} | {run['status']} | {run['seconds']} | {run['requests']} | "
                         f"{cov['pass']}/{cov['fail']}/{cov['skipped']}/{cov['error']} | {len(run['detected'])} |")
        for run in r["runs"]:
            if run["not_evaluated"]:
                lines += ["", f"Sin evaluar en la ejecución {run['number']}:", ""] + [f"- {x}" for x in run["not_evaluated"]]
        lines += ["", "Detectado (primera ejecución):", ""]
        lines += [f"- [{sev}] `{t}` {op or '(API)'} · {ident}" for t, op, ident, sev in r["runs"][0]["detected"]] or ["- Nada."]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", default="https://127.0.0.1:9443")
    ap.add_argument("--vampi-direct", default="http://127.0.0.1:5000")
    ap.add_argument("--hardened-direct", default="https://127.0.0.1:8443")
    ap.add_argument("--out", default=str(ROOT / "audits/plataforma"))
    args = ap.parse_args()
    c = Client(args.platform)
    user, pw = f"val{uuid.uuid4().hex[:8]}", f"Una-Clave-Larga-{uuid.uuid4().hex[:8]}"
    must(c.call("POST", "/auth/register", {"username": user, "email": f"{user}@example.com", "password": pw}), 201)
    c.token = must(c.call("POST", "/auth/login", {"username": user, "password": pw}))["access_token"]
    must(c.call("POST", "/me/terms", {"version": must(c.call("GET", "/me"))["terms"]["current_version"]}))
    try:
        results = {}
        for key, name, url, spec, users in targets(args, c):
            print(f"Auditando {name}…", flush=True)
            results[key] = audit(c, key, name, url, spec, users)
    finally:
        c.call("DELETE", "/me", {"current_password": pw, "confirm_username": user})
    ev = evaluate(results)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "validacion.json").write_text(json.dumps({"evaluation": ev, "results": results}, ensure_ascii=False, indent=2),
                                         encoding="utf-8")
    md = markdown(results, ev)
    (out / "validacion.md").write_text(md, encoding="utf-8")
    print(md)
    return 0 if ev["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
