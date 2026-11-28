"""Manejo global de errores: application/problem+json (RFC 9457).

Todas las respuestas de error tienen el mismo formato, pensado para el
frontend:

    {
      "type": "about:blank",              # o "urn:kotaro:problem:<código>"
      "title": "No encontrado",           # mensaje seguro, en español
      "status": 404,
      "code": "not_found",                # estable: el frontend decide por él
      "request_id": "<id>",
      "errors": [{"field": "email", "msg": "..."}]   # solo en 422
    }

Nunca salen trazas, rutas, SQL ni versiones: el detalle queda en el log,
enlazado por el request_id (como en el laboratorio, hardened/app/errors.py).
"""

from __future__ import annotations

import logging
import re
import uuid

from flask import Flask, g, jsonify, request
from pydantic import ValidationError
from sqlalchemy.exc import DataError, OperationalError
from werkzeug.exceptions import HTTPException

log = logging.getLogger("kotaro.errors")
PROBLEM_JSON = "application/problem+json"

# Código estable y título seguro por estado. Los títulos de Werkzeug no se reenvían.
STATUS = {
    400: ("bad_request", "Petición inválida"),
    401: ("unauthenticated", "No autenticado"),
    403: ("forbidden", "Prohibido"),
    404: ("not_found", "No encontrado"),
    405: ("method_not_allowed", "Método no permitido"),
    409: ("conflict", "Conflicto"),
    413: ("payload_too_large", "El cuerpo de la petición es demasiado grande"),
    415: ("unsupported_media_type", "Content-Type debe ser application/json"),
    422: ("validation_error", "Datos inválidos"),
    429: ("rate_limited", "Demasiados intentos, intenta más tarde"),
    500: ("internal_error", "Error interno"),
    503: ("unavailable", "Servicio no disponible, intenta más tarde"),
}


class ApiError(Exception):
    """Error controlado: estado, título seguro y, opcionalmente, un código propio."""

    def __init__(self, status: int, title: str | None = None, *, code: str | None = None,
                 headers: dict | None = None, extra: dict | None = None):
        super().__init__(title)
        default_code, default_title = STATUS.get(status, ("error", "Error"))
        self.status = status
        self.title = title or default_title
        self.code = code or default_code
        self.custom_code = code is not None
        self.headers = headers or {}
        self.extra = extra or {}  # campos adicionales seguros (p. ej. mfa_required)


_REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def request_id() -> str:
    """Reutiliza el $request_id de Nginx (lo sobrescribe siempre; el cliente no lo fija)."""
    if "request_id" not in g:
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
    return g.request_id


def problem(status: int, title: str | None = None, *, code: str | None = None,
            custom: bool = False, **extra):
    default_code, default_title = STATUS.get(status, ("error", "Error"))
    code = code or default_code
    body = {
        "type": f"urn:kotaro:problem:{code.replace('_', '-')}" if custom else "about:blank",
        "title": title or default_title,
        "status": status,
        "code": code,
        **extra,
        "request_id": request_id(),
    }
    response = jsonify(body)
    response.status_code = status
    response.mimetype = PROBLEM_JSON
    return response


def validation_detail(exc: ValidationError) -> list[dict[str, str]]:
    """Campo y motivo de cada error, sin reflejar el valor recibido (puede ser una contraseña)."""
    detail = []
    for err in exc.errors(include_input=False, include_url=False):
        field = ".".join(str(p) for p in err.get("loc", ())) or "body"
        detail.append({"field": field, "msg": err.get("msg", "inválido")})
    return detail


def register_error_handlers(app: Flask) -> None:
    @app.before_request
    def _assign_request_id() -> None:
        request_id()

    @app.after_request
    def _expose_request_id(response):
        response.headers["X-Request-ID"] = request_id()
        return response

    @app.errorhandler(ApiError)
    def _api_error(exc: ApiError):
        response = problem(exc.status, exc.title, code=exc.code, custom=exc.custom_code, **exc.extra)
        response.headers.update(exc.headers)
        if exc.status == 401 and "WWW-Authenticate" not in response.headers:
            response.headers["WWW-Authenticate"] = 'Bearer realm="kotaro-platform"'
        return response

    @app.errorhandler(ValidationError)
    def _validation_error(exc: ValidationError):
        return problem(422, errors=validation_detail(exc))

    @app.errorhandler(HTTPException)
    def _http_error(exc: HTTPException):
        response = problem(exc.code or 500)
        if exc.code == 405 and exc.valid_methods:
            response.headers["Allow"] = ", ".join(exc.valid_methods)
        if exc.code == 429 and exc.response is not None and "Retry-After" in exc.response.headers:
            response.headers["Retry-After"] = exc.response.headers["Retry-After"]
        return response

    @app.errorhandler(OperationalError)
    def _db_unavailable(exc: OperationalError):
        log.error("Base de datos no disponible", extra={
            "request_id": request_id(), "path": request.path, "error": type(exc.orig).__name__})
        response = problem(503)
        response.headers["Retry-After"] = "5"
        return response

    @app.errorhandler(DataError)
    def _data_error(exc: DataError):
        log.warning("Dato rechazado por la base de datos", extra={
            "request_id": request_id(), "path": request.path, "error": type(exc.orig).__name__})
        return problem(400)

    @app.errorhandler(Exception)
    def _unhandled(exc: Exception):
        log.exception("Error no controlado",
                      extra={"request_id": request_id(), "path": request.path, "method": request.method})
        return problem(500)
