"""Verificación de propiedad de la API (ADR-016; hindama RF-17 a RF-21).

Antes de enviar una sola petición de prueba, el usuario demuestra que
controla el host publicando el código de su proyecto:

- file: el archivo https://<host>/.well-known/kotaro-verification.txt contiene el código.
- dns:  un registro TXT en <host> con el valor "kotaro-verification=<código>".
- lab:  solo con el modo laboratorio activo y para un destino de KOTARO_LAB_TARGETS.

Si falla, se dice por qué (sin exponer nada interno): file_not_found,
content_mismatch, dns_missing, dns_error, connection_error, timeout,
tls_error, blocked_destination, lab_not_allowed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

from .security.safe_http import BlockedDestination, FetchError, SafeClient, Target, split_authority

WELL_KNOWN_PATH = "/.well-known/kotaro-verification.txt"
DNS_PREFIX = "kotaro-verification="
_PRINTABLE = re.compile(r"[^\x20-\x7e]")

TxtResolver = Callable[[str], Iterable[str]]


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    method: str
    reason: str | None = None
    found: str | None = None   # lo que se encontró (recortado), para ayudar a corregir


def _snippet(text: str) -> str:
    return _PRINTABLE.sub("?", text.strip())[:80]


def check_file(base_url: str, authority: str, code: str, client: SafeClient) -> VerificationResult:
    scheme = base_url.split("://", 1)[0]
    url = f"{scheme}://{authority}{WELL_KNOWN_PATH}"
    try:
        response = client.get(url, max_bytes=1024)
    except BlockedDestination as exc:
        return VerificationResult(False, "file", "blocked_destination", exc.reason)
    except FetchError as exc:
        return VerificationResult(False, "file", exc.reason)
    if response.status != 200:
        return VerificationResult(False, "file", "file_not_found", f"HTTP {response.status}")
    # Un archivo guardado con BOM (el Bloc de notas de Windows lo pone) sigue siendo el mismo código.
    content = response.text().lstrip("\ufeff").strip()
    if content != code:
        return VerificationResult(False, "file", "content_mismatch", _snippet(content))
    return VerificationResult(True, "file")


def dns_txt_resolver(name: str) -> list[str]:  # pragma: no cover - consulta DNS real
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    try:
        answer = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        raise FetchError("dns_error") from exc
    return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]


def check_dns(authority: str, code: str, resolver: TxtResolver = dns_txt_resolver) -> VerificationResult:
    host, _ = split_authority(authority)
    if re.fullmatch(r"[0-9.]+|[0-9a-f:]+", host):
        return VerificationResult(False, "dns", "dns_not_applicable")  # una IP no tiene registros TXT
    try:
        records = list(resolver(host))
    except FetchError as exc:
        return VerificationResult(False, "dns", exc.reason)
    if f"{DNS_PREFIX}{code}" in (r.strip() for r in records):
        return VerificationResult(True, "dns")
    ours = [r for r in records if r.strip().startswith(DNS_PREFIX)]
    return VerificationResult(False, "dns", "content_mismatch" if ours else "dns_missing",
                              _snippet(ours[0]) if ours else None)


def check_lab(authority: str, is_lab: bool, lab_mode: bool, lab_targets: tuple[str, ...]) -> VerificationResult:
    if is_lab and lab_mode and authority in lab_targets:
        return VerificationResult(True, "lab")
    return VerificationResult(False, "lab", "lab_not_allowed")


def target_for(authority: str, is_lab: bool, lab_mode: bool, lab_targets: tuple[str, ...]) -> Target:
    """El único destino permitido para un proyecto: su host, y la excepción de laboratorio si aplica."""
    return Target(authority, lab=bool(is_lab and lab_mode and authority in lab_targets))
