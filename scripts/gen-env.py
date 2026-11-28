"""Genera .env a partir de .env.example con secretos aleatorios.

    python scripts/gen-env.py            # crea .env (se niega a sobrescribirlo)
    python scripts/gen-env.py --force    # lo reemplaza (pierdes las contraseñas actuales)

Lo usa el CI y sirve para el arranque local. Reemplaza cada valor de ejemplo
("cambia_esto...", "genera_con...") por uno aleatorio de secrets.token_urlsafe
y deja igual el resto (nombres, puertos, CORS...). Nunca imprime los valores.
"""

from __future__ import annotations

import base64
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
TARGET = ROOT / ".env"

# Longitud en bytes aleatorios de cada secreto (token_urlsafe da ~1,3 caracteres por byte).
LENGTHS = {"JWT_SECRET": 64}
DEFAULT_BYTES = 32
PLACEHOLDER = re.compile(r"^(cambia_esto|genera_con)")


def main() -> int:
    if TARGET.exists() and "--force" not in sys.argv:
        print(f"{TARGET.name} ya existe; usa --force para reemplazarlo.", file=sys.stderr)
        return 1

    out, generated = [], []
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Z_][A-Z0-9_]*)=(\S*)(.*)$", line)
        if m and PLACEHOLDER.match(m.group(2)):
            name = m.group(1)
            if name.endswith("_TOTP_SECRET"):
                # Los secretos TOTP van en base32 (lo que leen las apps de autenticación).
                value = base64.b32encode(secrets.token_bytes(20)).decode()
            else:
                # token_urlsafe(32) = 32 bytes en base64 URL-safe: sirve también
                # como llave AES-256 (DATA_ENCRYPTION_KEY).
                value = secrets.token_urlsafe(LENGTHS.get(name, DEFAULT_BYTES))
            line = f"{name}={value}"
            generated.append(name)
        out.append(line)

    TARGET.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print(f"{TARGET.name} creado con {len(generated)} secretos aleatorios: {', '.join(generated)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
