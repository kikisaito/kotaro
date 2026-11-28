"""Cifrado de datos en reposo con AES-256-GCM (ISO 27002 8.24).

Basado en la ADR-007 del proyecto hindama:

- Formato guardado: versión de la llave (1 byte) || nonce (12) || texto cifrado || tag (16).
- Nonce aleatorio en cada cifrado: dos cifrados del mismo valor nunca coinciden.
- Dato asociado (AAD): propósito + id de la fila + versión de la llave. Un valor
  cifrado no se puede copiar a otra fila ni a otro campo, y alterar el byte de
  versión hace fallar la autenticación.
- La llave vive fuera de la BD (variable de entorno DATA_ENCRYPTION_KEY, propia
  de la plataforma) y por tanto fuera de los respaldos de la BD. Cifra los
  secretos TOTP y, desde la fase 5, las credenciales de las identidades.
- La versión permite rotar: agregar una llave nueva sin dejar ilegibles las
  filas viejas (hoy hay una sola, la versión 1).
"""

from __future__ import annotations

import os
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

KEY_VERSION = 1
_NONCE = 12


class DecryptionError(Exception):
    """El valor no se puede descifrar (llave equivocada, fila ajena o alterado)."""


def _aad(purpose: str, row_id: uuid.UUID, version: int) -> bytes:
    # Prefijo propio: un valor cifrado del laboratorio no se descifra aquí.
    return f"kotaro-platform:{purpose}:{row_id}:v{version}".encode()


def _key(version: int, key: bytes | None) -> bytes:
    if key is not None:
        return key
    keys = current_app.extensions["kotaro.config"].data_encryption_keys
    if version not in keys:
        raise DecryptionError("versión de llave no disponible")
    return keys[version]


def encrypt(plaintext: str, *, purpose: str, row_id: uuid.UUID, key: bytes | None = None) -> bytes:
    nonce = os.urandom(_NONCE)
    ct = AESGCM(_key(KEY_VERSION, key)).encrypt(
        nonce, plaintext.encode("utf-8"), _aad(purpose, row_id, KEY_VERSION))
    return bytes([KEY_VERSION]) + nonce + ct


def decrypt(blob: bytes, *, purpose: str, row_id: uuid.UUID, key: bytes | None = None) -> str:
    if not blob or len(blob) < 1 + _NONCE + 16:
        raise DecryptionError("valor cifrado con formato inválido")
    version, nonce, ct = blob[0], blob[1:1 + _NONCE], blob[1 + _NONCE:]
    try:
        return AESGCM(_key(version, key)).decrypt(nonce, ct, _aad(purpose, row_id, version)).decode("utf-8")
    except InvalidTag:
        raise DecryptionError("no se pudo autenticar el valor cifrado") from None
