"""Cifrado en reposo de los secretos de los libros (AES-256-GCM)

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28

ISO 27002 8.24; checklist: "cifrado de datos en reposo". Basado en la ADR-007
de hindama.

- books.secret (texto) pasa a books.secret_enc (BYTEA), cifrado con
  app/security/crypto.py: AAD = "book_secret" + id del libro + versión de la
  llave. Un secreto copiado a otro libro no se puede descifrar.
- Los secretos existentes se cifran en esta misma migración (y el downgrade
  los descifra): es reversible sin pérdida.
- La llave viene de DATA_ENCRYPTION_KEY: la BD y sus respaldos nunca la tienen.
  Un volcado robado, aun descifrado con la llave de age, no muestra los
  secretos.
- kotaro_app pasa a poder escribir secret_enc y el id (la API genera el id
  antes de insertar, porque forma parte del cifrado).
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.config import _encryption_key
from app.security.crypto import decrypt, encrypt

revision: str = "0003"
down_revision: Union[str, Sequence[str], None] = "0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

PURPOSE = "book_secret"
# 2000 caracteres en UTF-8 son hasta 8000 bytes, más 29 de versión, nonce y tag.
MAX_BYTES = 8100


def upgrade() -> None:
    key = _encryption_key("DATA_ENCRYPTION_KEY")
    bind = op.get_bind()

    op.execute("ALTER TABLE kotaro.books ADD COLUMN secret_enc BYTEA")
    rows = bind.execute(sa.text("SELECT id, secret FROM kotaro.books")).all()
    for book_id, secret in rows:
        bind.execute(
            sa.text("UPDATE kotaro.books SET secret_enc = :e WHERE id = :i"),
            {"e": encrypt(secret, purpose=PURPOSE, row_id=book_id, key=key), "i": book_id},
        )

    op.execute(f"""
        ALTER TABLE kotaro.books
            ALTER COLUMN secret_enc SET NOT NULL,
            ADD CONSTRAINT books_secret_enc_ck
                CHECK (octet_length(secret_enc) BETWEEN 30 AND {MAX_BYTES}),
            DROP COLUMN secret
    """)
    # Al borrar la columna se van también sus permisos por columna.
    op.execute("GRANT INSERT (id, owner_id, title, secret_enc) ON kotaro.books TO kotaro_app")
    op.execute("GRANT UPDATE (title, secret_enc) ON kotaro.books TO kotaro_app")
    print(f"  {len(rows)} secreto(s) de libros cifrados")


def downgrade() -> None:
    key = _encryption_key("DATA_ENCRYPTION_KEY")
    bind = op.get_bind()

    op.execute("ALTER TABLE kotaro.books ADD COLUMN secret VARCHAR(2000)")
    rows = bind.execute(sa.text("SELECT id, secret_enc FROM kotaro.books")).all()
    for book_id, blob in rows:
        bind.execute(
            sa.text("UPDATE kotaro.books SET secret = :s WHERE id = :i"),
            {"s": decrypt(bytes(blob), purpose=PURPOSE, row_id=book_id, key=key), "i": book_id},
        )
    op.execute("""
        ALTER TABLE kotaro.books
            ALTER COLUMN secret SET NOT NULL,
            ADD CONSTRAINT books_secret_ck CHECK (length(secret) > 0),
            DROP COLUMN secret_enc
    """)
    op.execute("REVOKE INSERT (id) ON kotaro.books FROM kotaro_app")
    op.execute("GRANT INSERT (owner_id, title, secret) ON kotaro.books TO kotaro_app")
    op.execute("GRANT UPDATE (title, secret) ON kotaro.books TO kotaro_app")
