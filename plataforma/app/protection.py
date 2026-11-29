"""Paquete de protección (fase 10; ADR-019): recomendaciones desplegables, nunca modificaciones.

A partir de una ejecución completada, genera un .zip con:

- nginx.conf: el gateway de Kotaro adaptado a la API del usuario, con SOLO
  las mitigaciones que piden sus hallazgos (cabeceras, HSTS, TLS, banner,
  CORS, errores genéricos, tamaño de cuerpo, límites global y por ruta);
- docker-compose.yml: el gateway y el SIEM (Vector, Loki, Alertmanager);
- siem/vector.yaml, siem/loki.yaml, siem/rules.yaml, siem/alertmanager.yml:
  los registros del gateway al SIEM y sus reglas de alerta;
- LEEME.md: qué cubre, qué NO cubre (las fallas de código: BOLA, BFLA, mass
  assignment, inyección...) y cómo desplegarlo y comprobarlo con Kotaro.

Nada de lo que escribe el usuario entra sin validar: el destino sale de la
URL base ya normalizada del proyecto y se vuelve a validar aquí; las rutas
de login, con una expresión estricta. El .zip es determinista (fechas y
orden fijos): el mismo origen da el mismo sha256.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from urllib.parse import urlsplit

TEMPLATE_VERSION = "1.0"
ALL_MITIGATIONS = ("security_headers", "hsts", "tls_only", "hide_server_info", "cors_restrict", "generic_errors",
                   "body_size_limit", "rate_limit_global", "rate_limit_route")
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_PATH = re.compile(r"^/[A-Za-z0-9._~/-]{0,199}$")
_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


class PackageError(ValueError):
    pass


@dataclass
class PackageInput:
    project_name: str
    base_url: str
    run_number: int
    findings: list[dict]                     # {"id", "finding_type", "severity", "title", "mitigation", "module"}
    login_paths: list[str] = field(default_factory=list)


@dataclass
class Package:
    data: bytes
    sha256: str
    mitigations: list[str]
    finding_ids: list[str]
    files: list[str]


def _upstream(base_url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not _HOST.fullmatch(host) or parts.username or parts.password:
        raise PackageError("base_url")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path.rstrip("/")
    if path and not _PATH.fullmatch(path):
        raise PackageError("base_path")
    return parts.scheme, host, port, path


def _ascii_comment(text: str) -> str:
    """Un texto del usuario solo puede aparecer en comentarios, y saneado."""
    return re.sub(r"[^A-Za-z0-9 ._-]", "_", text)[:80]


# --- nginx.conf ------------------------------------------------------------------------------

def nginx_conf(inp: PackageInput, mitigations: set[str]) -> str:
    scheme, host, port, path = _upstream(inp.base_url)
    m = mitigations
    out: list[str] = [
        f"# Gateway de protección generado por Kotaro (plantilla {TEMPLATE_VERSION})",
        f"# Proyecto: {_ascii_comment(inp.project_name)} · ejecución {int(inp.run_number)}",
        "# Revisa antes de desplegar. Kotaro no modifica tu API: esto va DELANTE de ella.",
        f"# Mitigaciones activas: {', '.join(sorted(m)) or 'ninguna (solo registro al SIEM)'}",
        "",
        "worker_processes auto;", "pid /tmp/nginx.pid;", "error_log /dev/stderr warn;", "",
        "events { worker_connections 1024; }", "",
        "http {",
        "    default_type application/json;",
        "    charset utf-8;",
        "    client_body_temp_path /tmp/client_temp;", "    proxy_temp_path /tmp/proxy_temp;",
        "    fastcgi_temp_path /tmp/fastcgi_temp;", "    uwsgi_temp_path /tmp/uwsgi_temp;", "    scgi_temp_path /tmp/scgi_temp;",
    ]
    if "hide_server_info" in m:
        out += ["", "    # configuration.server_banner: sin versión del servidor", "    server_tokens off;"]
    if "body_size_limit" in m:
        out += ["", "    # resource_consumption.no_body_limit: cuerpos acotados (ajusta al mayor que uses)",
                "    client_max_body_size 1m;", "    client_body_timeout 10s;", "    client_header_timeout 10s;"]
    if "rate_limit_global" in m:
        out += ["", "    # resource_consumption.no_rate_limit", "    limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;"]
    if "rate_limit_route" in m:
        out += ["", "    # resource_consumption.login_no_rate_limit", "    limit_req_zone $binary_remote_addr zone=login:10m rate=30r/m;"]
    if m & {"rate_limit_global", "rate_limit_route"}:
        out += ["    limit_req_status 429;"]
    out += [
        "",
        "    # Registros en JSON al SIEM (siem/vector.yaml); sin query string ni cabeceras sensibles.",
        "    log_format json escape=json",
        "        '{\"time\":\"$time_iso8601\",\"remote_addr\":\"$remote_addr\",\"method\":\"$request_method\",'",
        "        '\"path\":\"$uri\",\"status\":$status,\"bytes\":$body_bytes_sent,\"duration_s\":$request_time,'",
        "        '\"request_id\":\"$request_id\",\"user_agent\":\"$http_user_agent\"}';",
        "    access_log /dev/stdout json;",
        "    access_log syslog:server=vector:5140,tag=gateway,nohostname json;",
        "",
        "    ssl_protocols TLSv1.2 TLSv1.3;",
        "    ssl_prefer_server_ciphers off;",
        "    ssl_session_tickets off;",
        "",
        "    server {",
        "        listen 8443 ssl;",
        "        server_name _;",
        "        ssl_certificate     /etc/nginx/certs/gateway.pem;",
        "        ssl_certificate_key /etc/nginx/certs/gateway-key.pem;",
    ]
    if "tls_only" in m:
        out += ["        # configuration.no_tls: HTTP plano al puerto TLS -> HTTPS",
                "        error_page 497 =301 https://$host:8443$request_uri;"]
    if "security_headers" in m or "hsts" in m:
        out += ["", "        # Cabeceras de seguridad (\"always\": también en 4xx y 5xx); se ocultan las de la API."]
    if "hsts" in m:
        out += ["        add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                "        proxy_hide_header Strict-Transport-Security;"]
    if "security_headers" in m:
        for name, value in (("X-Content-Type-Options", "nosniff"),
                            ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
                            ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store")):
            out += [f"        add_header {name} \"{value}\" always;", f"        proxy_hide_header {name};"]
    if "hide_server_info" in m:
        out += ["        proxy_hide_header Server;", "        proxy_hide_header X-Powered-By;"]
    if "cors_restrict" in m:
        out += ["", "        # configuration.cors_permissive: sin CORS hacia orígenes ajenos. Si necesitas",
                "        # uno concreto, añádelo aquí explícitamente (nunca reflejes el Origin recibido).",
                "        proxy_hide_header Access-Control-Allow-Origin;",
                "        proxy_hide_header Access-Control-Allow-Credentials;"]
    upstream = f"{scheme}://{host}:{port}{path}"
    out += [
        "", "        proxy_http_version 1.1;",
        f"        proxy_set_header Host {host};",
        "        proxy_set_header X-Forwarded-For $remote_addr;",
        "        proxy_set_header X-Forwarded-Proto https;",
        "        proxy_set_header X-Request-ID $request_id;",
        "        proxy_connect_timeout 5s;", "        proxy_read_timeout 30s;",
    ]
    if scheme == "https":
        out += ["        proxy_ssl_server_name on;", f"        proxy_ssl_name {host};", "        proxy_ssl_verify on;",
                "        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;"]
    if "generic_errors" in m:
        out += ["", "        # configuration.verbose_errors: los errores de la API no salen con trazas",
                "        proxy_intercept_errors on;",
                "        error_page 400 = @e400;", "        error_page 404 = @e404;",
                "        error_page 500 502 503 504 = @e500;"]
    if "body_size_limit" in m:
        out += ["        error_page 413 = @e413;"]
    if m & {"rate_limit_global", "rate_limit_route"}:
        out += ["        error_page 429 = @e429;"]
    for login in sorted({p for p in inp.login_paths if _PATH.fullmatch(p)}) if "rate_limit_route" in m else []:
        out += ["", f"        location = {path}{login} {{", "            limit_req zone=login burst=5 nodelay;",
                f"            proxy_pass {scheme}://{host}:{port};", "        }"]
    out += ["", "        location / {"]
    if "rate_limit_global" in m:
        out += ["            limit_req zone=api burst=20 nodelay;"]
    out += [f"            proxy_pass {upstream};", "        }"]
    if "generic_errors" in m:
        out += ["        location @e400 { default_type application/json; return 400 '{\"error\":\"Petición inválida\",\"request_id\":\"$request_id\"}'; }",
                "        location @e404 { default_type application/json; return 404 '{\"error\":\"No encontrado\",\"request_id\":\"$request_id\"}'; }",
                "        location @e500 { default_type application/json; return 502 '{\"error\":\"Error del servicio\",\"request_id\":\"$request_id\"}'; }"]
    if "body_size_limit" in m:
        out += ["        location @e413 { default_type application/json; return 413 '{\"error\":\"Cuerpo demasiado grande\",\"request_id\":\"$request_id\"}'; }"]
    if m & {"rate_limit_global", "rate_limit_route"}:
        out += ["        location @e429 { default_type application/json; return 429 '{\"error\":\"Demasiadas peticiones\",\"request_id\":\"$request_id\"}'; }"]
    out += ["    }", "}", ""]
    return "\n".join(out)


# --- SIEM -------------------------------------------------------------------------------------

COMPOSE = """# Gateway y SIEM de protección generados por Kotaro (plantilla {version}).
#   1. Pon tu certificado en certs/gateway.pem y certs/gateway-key.pem.
#   2. docker compose up -d
#   3. Apunta tus clientes a https://<este-servidor>:8443 y vuelve a auditar con Kotaro.
x-hardening: &hardening
  security_opt: ["no-new-privileges:true"]
  cap_drop: [ALL]
  read_only: true
  tmpfs: [/tmp]
  restart: unless-stopped

services:
  gateway:
    image: nginxinc/nginx-unprivileged:1.28-alpine
    <<: *hardening
    ports: ["8443:8443"]
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./certs:/etc/nginx/certs:ro
    networks: [edge, siem]
    depends_on: [vector]

  vector:
    image: timberio/vector:0.62.0-alpine
    <<: *hardening
    volumes: ["./siem/vector.yaml:/etc/vector/vector.yaml:ro"]
    command: ["--config", "/etc/vector/vector.yaml"]
    networks: [siem]

  loki:
    image: grafana/loki:3.7.10
    <<: *hardening
    command: ["-config.file=/etc/loki/loki.yaml"]
    volumes:
      - ./siem/loki.yaml:/etc/loki/loki.yaml:ro
      - ./siem/rules.yaml:/etc/loki/rules/fake/rules.yaml:ro
      - loki-data:/loki
    networks: [siem]

  alertmanager:
    image: prom/alertmanager:v0.35.0
    <<: *hardening
    volumes: ["./siem/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro", "alertmanager-data:/alertmanager"]
    networks: [siem]

networks:
  edge: {{}}
  siem:
    internal: true

volumes:
  loki-data:
  alertmanager-data:
"""

VECTOR = """# Registros del gateway -> Loki (el gateway los envía por syslog UDP, sin bloquearse si Vector cae).
sources:
  gateway:
    type: syslog
    mode: udp
    address: 0.0.0.0:5140
transforms:
  parsed:
    type: remap
    inputs: [gateway]
    source: |
      parsed, err = parse_json(.message)
      if err == null { . = merge!(., parsed) }
      del(.message)
sinks:
  loki:
    type: loki
    inputs: [parsed]
    endpoint: http://loki:3100
    encoding: {codec: json}
    labels: {source: gateway}
"""

LOKI = """auth_enabled: false
server: {http_listen_port: 3100}
common:
  path_prefix: /loki
  storage: {filesystem: {chunks_directory: /loki/chunks, rules_directory: /loki/rules}}
  replication_factor: 1
  ring: {kvstore: {store: inmemory}}
schema_config:
  configs:
    - {from: "2024-01-01", store: tsdb, object_store: filesystem, schema: v13, index: {prefix: index_, period: 24h}}
limits_config: {retention_period: 2160h}
ruler:
  storage: {type: local, local: {directory: /etc/loki/rules}}
  rule_path: /tmp/rules
  alertmanager_url: http://alertmanager:9093
  enable_api: true
"""

RULES = """# Alertas del gateway (Loki ruler -> Alertmanager). Los umbrales son un punto de partida.
groups:
  - name: kotaro-gateway
    interval: 30s
    rules:
      - alert: RafagaFrenadaPorElGateway
        expr: sum by (remote_addr) (count_over_time({source="gateway"} | json | status = 429 [5m])) > 50
        labels: {severity: alta}
        annotations: {summary: "{{ $labels.remote_addr }} recibió más de 50 respuestas 429 en 5 min (posible fuerza bruta o scraping)."}
      - alert: ErroresDelServicio
        expr: sum(count_over_time({source="gateway"} | json | status >= 500 [5m])) > 20
        labels: {severity: alta}
        annotations: {summary: "Más de 20 errores 5xx en 5 min."}
      - alert: BarridoDeRutas
        expr: sum by (remote_addr) (count_over_time({source="gateway"} | json | status = 404 [5m])) > 100
        labels: {severity: media}
        annotations: {summary: "{{ $labels.remote_addr }} pidió más de 100 rutas inexistentes en 5 min (enumeración)."}
      - alert: AccesosDenegados
        expr: sum by (remote_addr) (count_over_time({source="gateway"} | json | status =~ "401|403" [5m])) > 30
        labels: {severity: media}
        annotations: {summary: "{{ $labels.remote_addr }} acumuló más de 30 respuestas 401/403 en 5 min."}
      - alert: GatewaySinRegistros
        expr: absent_over_time({source="gateway"}[15m])
        labels: {severity: media}
        annotations: {summary: "El SIEM no recibe registros del gateway desde hace 15 min."}
"""

ALERTMANAGER = """# Configura aquí tu destino real (correo, Slack, webhook...). Por defecto no envía nada.
route: {receiver: nadie, group_by: [alertname]}
receivers:
  - name: nadie
"""

CODE_ONLY = {
    "object_access": "BOLA: comprueba en cada consulta que el recurso pertenece a quien lo pide (filtra por dueño en la consulta, no después).",
    "function_access": "BFLA: autoriza por rol en el servidor en cada operación de administración; no basta con ocultarla.",
    "properties": "Propiedades: valida la entrada con una lista de campos permitidos y serializa la salida con una lista explícita.",
    "sql_injection": "Inyección SQL: consultas parametrizadas siempre; nunca concatenes valores en el SQL.",
    "authentication": "Autenticación: protege cada operación en el servidor y firma los tokens con un secreto largo y aleatorio.",
}


def readme(inp: PackageInput, mitigations: set[str], covered: list[dict], not_covered: list[dict]) -> str:
    lines = [f"# Paquete de protección · {_ascii_comment(inp.project_name)}", "",
             f"Generado por Kotaro a partir de la ejecución {int(inp.run_number)} (plantilla {TEMPLATE_VERSION}).",
             "Kotaro **no modifica tu API**: este gateway va delante de ella. Revísalo antes de desplegar.", "",
             "## Qué cubre", ""]
    if covered:
        lines += [f"- `{m}`" for m in sorted(mitigations)] + ["", "Hallazgos que mitiga:", ""]
        lines += [f"- [{f['severity']}] {f['title']}" for f in covered]
    else:
        lines += ["Ningún hallazgo de esta ejecución se mitiga en el gateway; el paquete solo envía sus registros al SIEM."]
    lines += ["", "## Qué NO cubre", "",
              "Estas fallas están en el código de tu API y el gateway no las puede arreglar:", ""]
    if not_covered:
        lines += [f"- [{f['severity']}] {f['title']}" for f in not_covered]
        lines += ["", "Cómo corregirlas:", ""]
        lines += [f"- {CODE_ONLY[m]}" for m in sorted({f["module"] for f in not_covered}) if m in CODE_ONLY]
    else:
        lines += ["- Ninguna detectada en esta ejecución."]
    lines += ["", "## Desplegar", "",
              "1. Copia tu certificado TLS a `certs/gateway.pem` y `certs/gateway-key.pem`.",
              "2. `docker compose up -d`",
              "3. Haz que tus clientes usen `https://<este-servidor>:8443`; la API debería quedar accesible solo desde el gateway.",
              "4. Configura en `siem/alertmanager.yml` a dónde llegan las alertas.", "",
              "## Comprobar", "",
              "En Kotaro, cambia la URL del proyecto a la del gateway, verifícala y repite la ejecución: los hallazgos",
              "de la sección «Qué cubre» deben quedar `resolved`.", ""]
    return "\n".join(lines)


def build(inp: PackageInput) -> Package:
    covered = [f for f in inp.findings if f.get("mitigation") in ALL_MITIGATIONS]
    not_covered = [f for f in inp.findings if f.get("mitigation") not in ALL_MITIGATIONS]
    mitigations = {f["mitigation"] for f in covered}
    if "tls_only" in mitigations:
        # Al pasar a HTTPS falta HSTS, que una API en HTTP no podía tener: se añade con el TLS.
        mitigations.add("hsts")
    files = {
        "nginx.conf": nginx_conf(inp, mitigations),
        "docker-compose.yml": COMPOSE.format(version=TEMPLATE_VERSION),
        "siem/vector.yaml": VECTOR, "siem/loki.yaml": LOKI, "siem/rules.yaml": RULES,
        "siem/alertmanager.yml": ALERTMANAGER,
        "certs/LEEME.txt": "Pon aquí gateway.pem y gateway-key.pem (tu certificado TLS).\n",
        "LEEME.md": readme(inp, mitigations, covered, not_covered),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, files[name].encode("utf-8"))
    data = buf.getvalue()
    return Package(data, hashlib.sha256(data).hexdigest(), sorted(mitigations),
                   sorted(str(f["id"]) for f in covered), sorted(files))
