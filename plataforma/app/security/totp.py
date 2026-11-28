"""TOTP (RFC 6238) para el segundo factor (ISO 27002 8.5).

Implementado con la biblioteca estándar (HMAC-SHA1, 6 dígitos, pasos de 30 s),
que es lo que usan las apps de autenticación (Google Authenticator, Aegis,
1Password…). Validado con los vectores de prueba del RFC 6238.

Contra repetición: verify() devuelve el paso de tiempo usado, y la API solo
acepta pasos mayores que el último aceptado para ese usuario. Un código
interceptado no sirve una segunda vez.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

DIGITS = 6
PERIOD = 30
WINDOW = 1  # acepta el paso anterior y el siguiente (desfase de reloj de ±30 s)
ISSUER = "Kotaro"


def new_secret() -> str:
    """160 bits aleatorios en base32 (lo que se escanea con el QR)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _key(secret_b32: str) -> bytes:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    return base64.b32decode(padded)


def code_at(secret_b32: str, step: int, digits: int = DIGITS) -> str:
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def verify(secret_b32: str, code: str, *, after_step: int = 0, now: float | None = None) -> int | None:
    """Devuelve el paso aceptado, o None si el código no vale.

    Compara en tiempo constante y rechaza pasos <= after_step (repetición).
    """
    if not (isinstance(code, str) and len(code) == DIGITS and code.isdigit()):
        return None
    step = current_step(now)
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if candidate > after_step and hmac.compare_digest(code_at(secret_b32, candidate), code):
            return candidate
    return None


def provisioning_uri(secret_b32: str, account: str) -> str:
    label = quote(f"{ISSUER}:{account}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={ISSUER}"
            f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}")
