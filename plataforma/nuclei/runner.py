"""Runner de Nuclei: una API mínima para que el worker lance escaneos (fase 8).

POST /scan  (Authorization: Bearer NUCLEI_RUNNER_TOKEN)
    {"target": "https://api.example.com", "proxy_token": "...", "rate_limit": 5,
     "timeout_seconds": 300, "severity": ["low", "medium", "high", "critical"]}
    -> {"findings": [...], "exit_code": 0, "timed_out": false, "stderr": "..."}
GET /health

El runner fija todo lo que importa para la seguridad; el worker solo elige
el destino, el permiso del proxy, el ritmo y la duración:
- el proxy es siempre EGRESS_PROXY (platform-proxy:3128), con el token del permiso;
- solo plantillas HTTP, sin las etiquetas dos, fuzz, intrusive ni brute-force;
- sin interactsh (no hay callbacks a servidores externos) y sin actualizaciones;
- nuclei corre sin shell, con la lista de argumentos fija y un tiempo máximo.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import subprocess  # nosec B404 - argumentos fijos, sin shell
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit

TOKEN = os.environ.get("NUCLEI_RUNNER_TOKEN", "")
TEMPLATES = os.environ.get("NUCLEI_TEMPLATES", "/templates/nuclei-templates/http")
PROXY = os.environ.get("EGRESS_PROXY", "platform-proxy:3128")
SEVERITIES = {"info", "low", "medium", "high", "critical"}
EXCLUDED_TAGS = "dos,fuzz,intrusive,brute-force,bruteforce,dast,oast"
# Las familias que tienen sentido contra una API (~560 plantillas). Las de tecnologías,
# exposición y misconfig genéricas suman miles y no caben en la duración de una ejecución.
TAGS = "jwt,cors,swagger,graphql,debug,api,headers,token,disclosure"
MAX_FINDINGS = 500
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,100}$")


def command(target: str, proxy_token: str, rate_limit: int, severity: list[str]) -> list[str]:
    return ["nuclei", "-u", target, "-t", TEMPLATES, "-pt", "http",
            "-proxy", f"http://kotaro:{quote(proxy_token, safe='')}@{PROXY}",
            "-rl", str(rate_limit), "-c", "4", "-bs", "1", "-timeout", "10", "-retries", "0",
            "-mhe", "50", "-s", ",".join(severity), "-tags", TAGS, "-etags", EXCLUDED_TAGS,
            "-ni", "-duc", "-nc", "-jsonl", "-silent", "-omit-raw", "-H", "User-Agent: Kotaro-Scanner/0.3 (nuclei)"]


def validate(body: dict) -> tuple[str, str, int, int, list[str]]:
    target = body.get("target")
    parts = urlsplit(target) if isinstance(target, str) else None
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname or parts.username or len(target) > 300             or any(ch.isspace() or ord(ch) < 32 for ch in target):
        raise ValueError("target")      # sin espacios ni caracteres de control: una URL, no argumentos
    token = body.get("proxy_token")
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise ValueError("proxy_token")
    rate = body.get("rate_limit", 5)
    timeout = body.get("timeout_seconds", 300)
    severity = body.get("severity", ["low", "medium", "high", "critical"])
    if not (isinstance(rate, int) and 1 <= rate <= 20 and isinstance(timeout, int) and 10 <= timeout <= 1800):
        raise ValueError("limits")
    if not (isinstance(severity, list) and severity and set(severity) <= SEVERITIES):
        raise ValueError("severity")
    return target, token, rate, timeout, severity


def scan(body: dict) -> dict:
    target, token, rate, timeout, severity = validate(body)
    lines: list[str] = []
    proc = subprocess.Popen(command(target, token, rate, severity), stdout=subprocess.PIPE,  # nosec B603
                            stderr=subprocess.PIPE, text=True)
    timer = threading.Timer(timeout, proc.kill)      # lo hallado hasta el corte se conserva
    timer.start()
    try:
        for line in proc.stdout:
            lines.append(line)
            if len(lines) >= MAX_FINDINGS:
                proc.kill()
                break
        err = proc.stderr.read()[-2000:] if proc.stderr else ""
        code = proc.wait()
    finally:
        timed_out = not timer.is_alive() and proc.returncode not in (0, None) and len(lines) < MAX_FINDINGS
        timer.cancel()
    findings = []
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        findings.append({"template_id": item.get("template-id"), "name": info.get("name"),
                         "severity": info.get("severity"), "tags": info.get("tags"),
                         "description": (info.get("description") or "")[:1000],
                         "reference": (info.get("reference") or [])[:5], "matched_at": item.get("matched-at"),
                         "matcher_name": item.get("matcher-name"), "type": item.get("type"),
                         "extracted": (item.get("extracted-results") or [])[:5],
                         "classification": info.get("classification")})
    return {"findings": findings, "exit_code": code, "timed_out": timed_out, "stderr": err}


class Handler(BaseHTTPRequestHandler):
    server_version = "kotaro-nuclei-runner"

    def log_message(self, fmt, *args):  # registros en JSON, sin el cuerpo (lleva el token del proxy)
        print(json.dumps({"event": "request", "path": self.path, "status": args[1] if len(args) > 1 else None}))

    def _send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        return self._send(404, {"code": "not_found"})

    def do_POST(self):  # noqa: N802
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {TOKEN}".encode()):
            return self._send(401, {"code": "unauthorized"})
        if self.path != "/scan":
            return self._send(404, {"code": "not_found"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > 16 * 1024:
            return self._send(413, {"code": "too_large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            return self._send(200, scan(body))
        except ValueError as exc:
            return self._send(422, {"code": "validation_error", "field": str(exc)})


if __name__ == "__main__":
    if len(TOKEN) < 32:
        raise SystemExit("NUCLEI_RUNNER_TOKEN debe tener al menos 32 caracteres")
    if not os.path.isdir(TEMPLATES):
        raise SystemExit(f"No hay plantillas en {TEMPLATES}: crea el volumen kotaro-nuclei (ver el Dockerfile)")
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # nosec B104 - solo en scannernet
