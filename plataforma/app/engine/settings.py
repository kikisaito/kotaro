"""Configuración del worker (no es la app Flask: no necesita JWT ni CORS)."""

from __future__ import annotations

import os
from dataclasses import dataclass

from ..config import DEFAULT_LAB_TARGETS, ENVIRONMENTS, _LAB_TARGET_RE, ConfigError, _flag, _int, _key32, _required


@dataclass(frozen=True)
class EngineSettings:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str
    data_key: bytes
    audit_hmac_key: bytes
    lab_mode: bool = False
    lab_targets: tuple[str, ...] = ()
    worker_name: str = "worker"
    # Escáneres (fase 8). Sin token, el módulo correspondiente informa que no está configurado.
    proxy_control: str = "platform-proxy:3129"
    proxy_control_token: str = ""
    egress_proxy: str = "platform-proxy:3128"
    zap_api: str = "platform-zap:8080"
    zap_api_key: str = ""
    nuclei_runner: str = "platform-nuclei:8000"
    nuclei_token: str = ""

    @property
    def internal_services(self) -> tuple[str, ...]:
        return (self.proxy_control, self.zap_api, self.nuclei_runner)

    @classmethod
    def from_env(cls) -> "EngineSettings":
        environment = os.environ.get("KOTARO_ENV", "development").strip().lower()
        if environment not in ENVIRONMENTS:
            raise ConfigError(f"KOTARO_ENV debe ser uno de {', '.join(ENVIRONMENTS)}")
        lab_mode = _flag("KOTARO_LAB_MODE")
        if lab_mode and environment == "production":
            raise ConfigError("KOTARO_LAB_MODE no se puede activar con KOTARO_ENV=production")
        targets: tuple[str, ...] = ()
        if lab_mode:
            raw = os.environ.get("KOTARO_LAB_TARGETS", "").strip()
            targets = tuple(t.strip().lower() for t in raw.split(",") if t.strip()) or DEFAULT_LAB_TARGETS
            if not all(_LAB_TARGET_RE.fullmatch(t) for t in targets):
                raise ConfigError("KOTARO_LAB_TARGETS tiene un destino inválido")
        return cls(
            db_host=_required("DB_HOST"), db_port=_int("DB_PORT", 5432, 1, 65535), db_name=_required("DB_NAME"),
            db_user=os.environ.get("DB_USER", "platform_worker"), db_password=_required("DB_PASSWORD"),
            data_key=_key32("DATA_ENCRYPTION_KEY"), audit_hmac_key=_key32("AUDIT_HMAC_KEY"),
            lab_mode=lab_mode, lab_targets=targets,
            worker_name=os.environ.get("HOSTNAME", "worker")[:100],
            proxy_control=os.environ.get("PROXY_CONTROL", "platform-proxy:3129"),
            proxy_control_token=os.environ.get("PROXY_CONTROL_TOKEN", ""),
            egress_proxy=os.environ.get("EGRESS_PROXY", "platform-proxy:3128"),
            zap_api=os.environ.get("ZAP_API", "platform-zap:8080"),
            zap_api_key=os.environ.get("ZAP_API_KEY", ""),
            nuclei_runner=os.environ.get("NUCLEI_RUNNER", "platform-nuclei:8000"),
            nuclei_token=os.environ.get("NUCLEI_RUNNER_TOKEN", ""),
        )
