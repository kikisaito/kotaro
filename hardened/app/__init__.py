"""API endurecida de kotaro."""

from __future__ import annotations

from flask import Flask, jsonify
from sqlalchemy import text
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config
from .db import get_session, init_db
from .errors import register_error_handlers
from .logging_setup import setup_logging
from .security.headers import init_security_headers
from .security.ratelimit import limiter


def create_app(config: Config | None = None) -> Flask:
    """Crea la app. Lanza ConfigError si falta un secreto: así no arranca."""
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

    # Nginx está delante: la IP real del cliente llega en X-Forwarded-For.
    # x_for=1 confía solo en el último salto (Nginx), que sobrescribe la
    # cabecera con $remote_addr, así que no se puede falsificar desde fuera.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    init_db(app, config)
    register_error_handlers(app)
    init_security_headers(app, config.cors_origins)
    limiter.init_app(app)

    from .routes import auth, books, mfa, users

    app.register_blueprint(auth.bp)
    app.register_blueprint(users.bp)
    app.register_blueprint(books.bp)
    app.register_blueprint(mfa.bp)

    @app.get("/health")
    @limiter.exempt
    def health():
        """Sonda de vida: el proceso responde (no depende de la BD)."""
        return jsonify(status="ok")

    @app.get("/health/ready")
    @limiter.exempt
    def ready():
        """Sonda de disponibilidad: la API puede atender (la BD responde).

        Sin detalles del error en la respuesta: 503 genérico si la BD no
        contesta (el manejador de OperationalError lo convierte).
        """
        get_session().execute(text("SELECT 1"))
        return jsonify(status="ready")

    return app
