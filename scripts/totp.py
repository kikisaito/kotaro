"""Genera el código TOTP actual de un secreto (para pruebas, scripts y la demo).

    python scripts/totp.py <secreto_base32>
    python scripts/totp.py --env SEED_ADMIN_TOTP_SECRET     # lo lee de .env

Hace lo mismo que una app de autenticación (RFC 6238: HMAC-SHA1, 6 dígitos,
30 s), solo con la biblioteca estándar. En el uso real, el código lo da la app
del teléfono; este script existe para automatizar pruebas.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import sys
import time
from pathlib import Path


def code(secret_b32: str, at: float | None = None) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    step = int((time.time() if at is None else at) // 30)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000).zfill(6)


def from_env(name: str) -> str:
    env = Path(__file__).resolve().parent.parent / ".env"
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} no está en .env")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--env":
        print(code(from_env(sys.argv[2])))
    elif len(sys.argv) == 2:
        print(code(sys.argv[1]))
    else:
        raise SystemExit(__doc__)
