"""Configuración de la plataforma, leída del entorno.

Falla al arrancar si falta algo o si la combinación es peligrosa: una
plataforma que envía peticiones a APIs ajenas no debe arrancar mal
configurada.

Modo laboratorio (ADR-016): con KOTARO_LAB_MODE=1 la plataforma puede auditar
los hosts de KOTARO_LAB_TARGETS (VAmPI y la API endurecida, en la red Docker)
sin verificación de propiedad. Nunca en producción: con KOTARO_ENV=production
la app se niega a arrancar si el modo está activo.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

ENVIRONMENTS = ("development", "test", "production")
DEFAULT_LAB_TARGETS = ("vampi-vulnerable:5000", "nginx:8443")

# host[:puerto], nombres de servicio de Docker: letras, dígitos, guiones y puntos.
_LAB_TARGET_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$")


class ConfigError(RuntimeError):
    """La configuración es inválida; la app no arranca."""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"Falta la variable de entorno obligatoria {name}")
    return value


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} debe ser un entero") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} debe estar entre {minimum} y {maximum}")
    return value


def _flag(name: str) -> bool:
    raw = os.environ.get(name, "0").strip().lower()
    if raw not in ("0", "1", "true", "false", ""):
        raise ConfigError(f"{name} debe ser 0 o 1")
    return raw in ("1", "true")


@dataclass(frozen=True)
class Config:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str

    environment: str = "development"
    cors_origins: tuple[str, ...] = ()
    lab_mode: bool = False
    lab_targets: tuple[str, ...] = ()

    # Igual que el laboratorio; el import de contratos tendrá su propio límite.
    max_content_length: int = 16 * 1024

    @classmethod
    def from_env(cls) -> "Config":
        environment = os.environ.get("KOTARO_ENV", "development").strip().lower()
        if environment not in ENVIRONMENTS:
            raise ConfigError(f"KOTARO_ENV debe ser uno de {', '.join(ENVIRONMENTS)}")

        origins = tuple(o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip())
        if "*" in origins:
            raise ConfigError("CORS_ORIGINS no puede contener '*'")

        lab_mode = _flag("KOTARO_LAB_MODE")
        if lab_mode and environment == "production":
            raise ConfigError("KOTARO_LAB_MODE no se puede activar con KOTARO_ENV=production")
        targets: tuple[str, ...] = ()
        if lab_mode:
            raw = os.environ.get("KOTARO_LAB_TARGETS", "").strip()
            targets = tuple(t.strip().lower() for t in raw.split(",") if t.strip()) or DEFAULT_LAB_TARGETS
            for target in targets:
                if not _LAB_TARGET_RE.fullmatch(target):
                    raise ConfigError(f"KOTARO_LAB_TARGETS tiene un destino inválido: {target!r}")

        return cls(
            db_host=_required("DB_HOST"),
            db_port=_int("DB_PORT", 5432, 1, 65535),
            db_name=_required("DB_NAME"),
            db_user=_required("DB_USER"),
            db_password=_required("DB_PASSWORD"),
            environment=environment,
            cors_origins=origins,
            lab_mode=lab_mode,
            lab_targets=targets,
        )
