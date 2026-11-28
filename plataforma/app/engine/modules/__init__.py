"""Registro de módulos del motor. La API solo acepta ejecutar módulos que estén aquí.

Fase 7: los siete módulos propios. ZAP y Nuclei llegan en la fase 8.

| Módulo                | OWASP | Riesgo | Qué detecta |
|-----------------------|-------|--------|-------------|
| authentication        | API2  | bajo   | operaciones sin autenticación, tokens inválidos aceptados, secreto JWT débil |
| configuration         | API8  | bajo   | cabeceras, banner, CORS, errores verbosos, HTTP sin TLS |
| object_access         | API1  | bajo   | BOLA: una identidad lee recursos de otra |
| function_access       | API5  | medio  | BFLA: quien no es admin ejecuta operaciones de admin |
| properties            | API3  | medio  | campos no declarados expuestos, mass assignment |
| resource_consumption  | API4  | medio  | sin límite de peticiones, login sin freno, cuerpo y paginación sin límite |
| sql_injection         | CWE-89| medio  | indicios de inyección SQL (errores y respuestas booleanas) |
"""

from __future__ import annotations

from ..runner import Module
from .authentication import AuthenticationModule
from .configuration import ConfigurationModule
from .function_access import FunctionAccessModule
from .object_access import ObjectAccessModule
from .properties import PropertiesModule
from .resource_consumption import ResourceConsumptionModule
from .sql_injection import SqlInjectionModule

MODULES: dict[str, Module] = {m.name: m for m in (
    AuthenticationModule(), ConfigurationModule(), ObjectAccessModule(), FunctionAccessModule(),
    PropertiesModule(), ResourceConsumptionModule(), SqlInjectionModule(),
)}
