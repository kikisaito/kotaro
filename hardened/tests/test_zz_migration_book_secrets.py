"""La migración 0003 cifra los secretos existentes y es reversible sin pérdida.

Va al final de la suite (zz): baja la BD a 0002 y la vuelve a subir. Como el
downgrade descifra y el upgrade vuelve a cifrar, ningún otro dato se pierde.
"""

from __future__ import annotations

from sqlalchemy import text

from .conftest import run_alembic


def test_upgrade_encrypts_and_downgrade_decrypts(api, make_user, db_scalar, owner_engine):
    user = make_user()
    token = api.token(user)
    secret = "dato que existía antes de la migración"
    assert api.post("/books/v1", {"book_title": "previo", "secret": secret}, token=token).status_code == 200

    # 0003 -> 0002: vuelve a la columna en claro, con el valor intacto.
    run_alembic("downgrade", "0002")
    assert db_scalar("SELECT secret FROM kotaro.books WHERE owner_id = :o", o=user.id) == secret

    # Un libro creado "antes" de la migración, directamente en claro.
    with owner_engine.begin() as conn:
        conn.execute(text("INSERT INTO kotaro.books (owner_id, title, secret) VALUES (:o, 'viejo', 'antiguo')"),
                     {"o": user.id})

    # 0002 -> 0003: todo queda cifrado y la API lo lee igual que antes.
    run_alembic("upgrade", "head")
    assert db_scalar("SELECT count(*) FROM information_schema.columns "
                     "WHERE table_schema = 'kotaro' AND table_name = 'books' AND column_name = 'secret'") == 0
    assert api.get("/books/v1/previo", token=token).get_json()["secret"] == secret
    assert api.get("/books/v1/viejo", token=token).get_json()["secret"] == "antiguo"
