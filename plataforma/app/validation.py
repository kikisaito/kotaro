"""Lectura y validación del body JSON y de la query string (copia de hardened/, ADR-015)."""

from __future__ import annotations

from typing import TypeVar

from flask import request
from pydantic import BaseModel

from .errors import ApiError

M = TypeVar("M", bound=BaseModel)


def parse_json(model: type[M]) -> M:
    """Valida el body contra `model` o lanza el error HTTP adecuado.

    - Content-Type distinto de application/json -> 415
    - JSON mal formado -> 400
    - Campos inválidos, faltantes o desconocidos -> 422 (vía ValidationError)
    - Body mayor que MAX_CONTENT_LENGTH -> 413 (lo corta Flask antes)
    """
    if not request.is_json:
        raise ApiError(415)
    data = request.get_json(silent=True)
    if data is None:
        raise ApiError(400, "El body no es un JSON válido")
    return model.model_validate(data)


def parse_query(model: type[M]) -> M:
    """Valida los parámetros de la query string (repetidos o desconocidos -> 422)."""
    args = request.args
    if any(len(args.getlist(k)) > 1 for k in args):
        raise ApiError(422, "Parámetro repetido en la query string")
    return model.model_validate(args.to_dict())
