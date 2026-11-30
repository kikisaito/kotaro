"""API de la plataforma de auditoría de Kotaro (PLAN-plataforma.md).

Fase 2: sondas de salud, errores RFC 9457, cabeceras, logs, rate limiting y
cuentas (registro, sesión, MFA, términos y baja) y, desde la fase 3, proyectos
y verificación de propiedad. Contratos y ejecuciones llegan después.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from flask import Flask, jsonify
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config
from .db import get_session, init_db
from .errors import register_error_handlers
from .logging_setup import setup_logging
from .security.headers import init_security_headers
from .security.ratelimit import limiter

__version__ = "0.6.0"


def create_app(config: Config | None = None) -> Flask:
    """Crea la app. Lanza ConfigError si la configuración es inválida."""
    config = config or Config.from_env()

    setup_logging()

    app = Flask(__name__)
    app.config.update(
        DEBUG=False,
        TESTING=False,
        PROPAGATE_EXCEPTIONS=False,
        MAX_CONTENT_LENGTH=config.max_content_length,
        JSON_SORT_KEYS=False,
    )
    app.extensions["kotaro.config"] = config

    # Nginx está delante y sobrescribe X-Forwarded-For con $remote_addr.
    # Detrás del BFF en otra red (Vercel → Railway): la IP del usuario, firmada. Va
    # DENTRO de ProxyFix: ProxyFix fija REMOTE_ADDR desde X-Forwarded-For y después la
    # cabecera firmada, si es válida, la sustituye (al revés, ProxyFix la pisaría).
    # TRUSTED_PROXY_HOPS: saltos de proxy delante de la API (1 con el gateway Nginx;
    # 2 en Railway, cuyo borde añade su propia IP a X-Forwarded-For).
    from .security.client_ip import BffClientIp, trusted_proxy_hops

    app.wsgi_app = ProxyFix(BffClientIp.from_env(app.wsgi_app), x_for=trusted_proxy_hops(), x_proto=1)

    init_db(app, config)
    register_error_handlers(app)
    init_security_headers(app, config.cors_origins)
    limiter.init_app(app)

    from .routes import accounts, admin, contracts, findings, identities, mfa, projects, reports, runs

    app.register_blueprint(accounts.bp)
    app.register_blueprint(mfa.bp)
    app.register_blueprint(projects.bp)
    app.register_blueprint(contracts.bp)
    app.register_blueprint(identities.bp)
    app.register_blueprint(runs.bp)
    app.register_blueprint(findings.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(admin.bp)

    @app.get("/health")
    @limiter.exempt
    def health():
        """Sonda de vida: el proceso responde (no depende de la BD)."""
        return jsonify(status="ok", version=__version__, lab_mode=config.lab_mode)

    contract = (Path(__file__).resolve().parent / "openapi.yaml").read_text(encoding="utf-8")
    contract_json = json.dumps(yaml.safe_load(contract), ensure_ascii=False)

    @app.get("/openapi.yaml")
    @limiter.exempt
    def openapi_document():
        """El contrato de la API (fase 12): para generar clientes y validar el frontend."""
        return app.response_class(contract, mimetype="application/yaml")

    @app.get("/openapi.json")
    @limiter.exempt
    def openapi_document_json():
        """El mismo contrato en JSON (para clientes sin un lector de YAML)."""
        return app.response_class(contract_json, mimetype="application/json")

    @app.get("/health/ready")
    @limiter.exempt
    def ready():
        """Sonda de disponibilidad: la BD responde (503 genérico si no)."""
        get_session().execute(text("SELECT 1"))
        return jsonify(status="ready")

    return app
