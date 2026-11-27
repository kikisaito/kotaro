"""API endurecida de kotaro."""

from __future__ import annotations

import logging

from flask import Flask, jsonify

from .config import Config
from .db import init_db
from .errors import register_error_handlers


def create_app(config: Config | None = None) -> Flask:
    """Crea la app. Lanza ConfigError si falta un secreto: así no arranca."""
    config = config or Config.from_env()

    logging.basicConfig(level=logging.INFO)

    app = Flask(__name__)
    app.config.update(
        DEBUG=False,
        TESTING=False,
        PROPAGATE_EXCEPTIONS=False,
        MAX_CONTENT_LENGTH=config.max_content_length,
        JSON_SORT_KEYS=False,
    )
    app.extensions["kotaro.config"] = config

    init_db(app, config)
    register_error_handlers(app)

    from .routes import auth, books, users

    app.register_blueprint(auth.bp)
    app.register_blueprint(users.bp)
    app.register_blueprint(books.bp)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app
