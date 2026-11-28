"""API de la plataforma de auditoría de Kotaro (PLAN-plataforma.md).

Fase 0: esqueleto. Sondas de salud, manejo de errores, cabeceras y logs. Los
recursos (cuentas, proyectos, ejecuciones...) llegan en las fases siguientes.
"""

from __future__ import annotations

from flask import Flask, jsonify
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config
from .db import get_session, init_db
from .errors import register_error_handlers
from .logging_setup import setup_logging
from .security.headers import init_security_headers

__version__ = "0.1.0"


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
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    init_db(app, config)
    register_error_handlers(app)
    init_security_headers(app, config.cors_origins)

    @app.get("/health")
    def health():
        """Sonda de vida: el proceso responde (no depende de la BD)."""
        return jsonify(status="ok", version=__version__, lab_mode=config.lab_mode)

    @app.get("/health/ready")
    def ready():
        """Sonda de disponibilidad: la BD responde (503 genérico si no)."""
        get_session().execute(text("SELECT 1"))
        return jsonify(status="ready")

    return app
