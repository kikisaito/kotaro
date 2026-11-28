"""Registro de módulos del motor. La API solo acepta ejecutar módulos que estén aquí.

Fase 6: el módulo piloto de configuración. Los demás (autenticación, BOLA,
BFLA, propiedades, consumo, SQLi) llegan en la fase 7, y ZAP y Nuclei en la 8.
"""

from __future__ import annotations

from ..runner import Module
from .configuration import ConfigurationModule

MODULES: dict[str, Module] = {m.name: m for m in (ConfigurationModule(),)}
