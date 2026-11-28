"""Manejo global de errores (copia de hardened/app/errors.py, ADR-015).

Todas las respuestas de error tienen el mismo formato JSON:

    {"error": "<mensaje>", "request_id": "<id>"}            # 4xx y 5xx
    {"error": "...", "detail": [...], "request_id": "..."}  # 422

Nunca salen trazas, rutas de archivo, SQL ni versiones. El detalle completo
queda en el log, enlazado por el request_id.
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

# Mensajes propios: no se reenvían las descripciones de Werkzeug.
MESSAGES = {
    400: "Petición inválida",
    401: "No autenticado",
    403: "Prohibido",
    404: "No encontrado",
    405: "Método no permitido",
    409: "Conflicto",
    413: "El cuerpo de la petición es demasiado grande",
    415: "Content-Type debe ser application/json",
    422: "Datos inválidos",
    429: "Demasiados intentos, intenta más tarde",
    503: "Servicio no disponible, intenta más tarde",
}


class ApiError(Exception):
    """Error controlado con un status y un mensaje seguro para el cliente."""

    def __init__(self, status: int, message: str | None = None, headers: dict | None = None,
                 extra: dict | None = None):
        super().__init__(message)
        self.status = status
        self.message = message or MESSAGES.get(status, "Error")
        self.headers = headers or {}
        self.extra = extra or {}  # campos adicionales seguros (p. ej. mfa_required)


_REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def request_id() -> str:
    """Id de la petición. Reutiliza el que genera Nginx ($request_id), para
    correlacionar el log de Nginx, el de la app y la respuesta. Nginx
    sobrescribe siempre la cabecera, así que un cliente no puede fijarla."""
    if "request_id" not in g:
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
    return g.request_id


def error_response(status: int, message: str | None = None, **extra):
    body = {"error": message or MESSAGES.get(status, "Error"), **extra, "request_id": request_id()}
    return jsonify(body), status


def validation_detail(exc: ValidationError) -> list[dict[str, str]]:
    """Campo y motivo de cada error, sin reflejar el valor recibido.

    Pydantic incluye el 'input' en sus errores; se descarta para no devolver
    (ni loguear) contraseñas u otros datos del cliente.
    """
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
        response, status = error_response(exc.status, exc.message, **exc.extra)
        response.headers.update(exc.headers)
        if status == 401 and "WWW-Authenticate" not in response.headers:
            response.headers["WWW-Authenticate"] = 'Bearer realm="kotaro"'
        return response, status

    @app.errorhandler(ValidationError)
    def _validation_error(exc: ValidationError):
        return error_response(422, detail=validation_detail(exc))

    @app.errorhandler(HTTPException)
    def _http_error(exc: HTTPException):
        status = exc.code or 500
        response, code = error_response(status)
        if status == 405 and exc.valid_methods:
            response.headers["Allow"] = ", ".join(exc.valid_methods)
        return response, code

    @app.errorhandler(OperationalError)
    def _db_unavailable(exc: OperationalError):
        # La BD no responde (caída, reiniciando, sin conexiones): 503 con
        # Retry-After, no un 500 que se confundiría con un bug. ISO 27002 8.14.
        log.error("Base de datos no disponible", extra={
            "request_id": request_id(), "path": request.path, "error": type(exc.orig).__name__})
        response, status = error_response(503, "Servicio no disponible, intenta más tarde")
        response.headers["Retry-After"] = "5"
        return response, status

    @app.errorhandler(DataError)
    def _data_error(exc: DataError):
        # Red de seguridad: un dato que la BD no puede representar (p. ej. un
        # carácter NUL que se escapó de la validación) es culpa de la petición,
        # no un error interno. Se registra para corregir la validación.
        log.warning("Dato rechazado por la base de datos", extra={
            "request_id": request_id(), "path": request.path, "error": type(exc.orig).__name__})
        return error_response(400)

    @app.errorhandler(Exception)
    def _unhandled(exc: Exception):
        # La traza completa va al log, nunca a la respuesta.
        log.exception(
            "Error no controlado",
            extra={"request_id": request_id(), "path": request.path, "method": request.method},
        )
        return error_response(500, "Error interno")
