"""Modelos ORM de la plataforma.

Fase 0: solo la base declarativa y el esquema. Las tablas (proyectos,
contratos, identidades, ejecuciones, hallazgos...) llegan en la fase 1 con
sus migraciones (PLAN-plataforma.md, sección 4).
"""

from __future__ import annotations

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

SCHEMA = "platform"


class Base(DeclarativeBase):
    metadata = MetaData(schema=SCHEMA)
