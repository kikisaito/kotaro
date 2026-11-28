"""Cifrado en reposo de los secretos de los libros (migración 0003).

ISO 27002 8.24; OWASP ASVS V6.1 (clasificación y protección de datos).
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import URL, create_engine, text
from sqlalchemy.exc import DBAPIError


def test_db_never_stores_the_secret_in_clear(api, make_user, db_scalar):
    user = make_user()
    secret = "contraseña del wifi: Kotaro-2026 · ñandú 🚀"
    token = api.token(user)
    assert api.post("/books/v1", {"book_title": "privado", "secret": secret}, token=token).status_code == 200
    stored = bytes(db_scalar("SELECT secret_enc FROM kotaro.books WHERE owner_id = :o", o=user.id))
    assert secret.encode() not in stored and b"wifi" not in stored
    assert stored[0] == 1                      # versión de la llave
    assert api.get("/books/v1/privado", token=token).get_json()["secret"] == secret


def test_same_secret_twice_gives_different_ciphertexts(api, make_user, db_scalar):
    user = make_user()
    token = api.token(user)
    for title in ("a", "b"):
        api.post("/books/v1", {"book_title": title, "secret": "igual"}, token=token)
    blobs = {bytes(b) for b in [db_scalar("SELECT secret_enc FROM kotaro.books WHERE owner_id = :o AND title = :t",
                                          o=user.id, t=t) for t in ("a", "b")]}
    assert len(blobs) == 2                     # nonce aleatorio: no se puede ver qué secretos coinciden


def test_longest_secret_roundtrip(api, make_user):
    user = make_user()
    token = api.token(user)
    secret = "€" * 2000                        # 2000 caracteres, 6000 bytes en UTF-8
    assert api.post("/books/v1", {"book_title": "largo", "secret": secret}, token=token).status_code == 200
    assert api.get("/books/v1/largo", token=token).get_json()["secret"] == secret


def test_ciphertext_copied_to_another_book_does_not_decrypt(api, make_user, make_book, owner_engine):
    # Alguien con acceso a la BD copia el secreto cifrado de un libro a otro
    # (incluso del mismo dueño): el AAD lleva el id del libro, así que no se
    # descifra y la API no devuelve nada del secreto.
    user = make_user()
    a = make_book(user, title="origen", secret="el secreto de verdad")
    make_book(user, title="destino", secret="otro")
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE kotaro.books SET secret_enc = (SELECT secret_enc FROM kotaro.books WHERE id = :a) "
                          "WHERE owner_id = :o AND title = 'destino'"), {"a": a["id"], "o": user.id})
    try:
        r = api.get("/books/v1/destino", token=api.token(user))
        assert r.status_code == 500 and set(r.get_json()) == {"error", "request_id"}
        assert "secreto" not in r.get_data(as_text=True)
    finally:
        # El libro alterado no se puede descifrar: si quedara, la migración de
        # vuelta (que descifra todo) fallaría, como debe ante un dato corrupto.
        with owner_engine.begin() as conn:
            conn.execute(text("DELETE FROM kotaro.books WHERE owner_id = :o AND title = 'destino'"),
                         {"o": user.id})


def test_there_is_no_plaintext_column_left(app_engine):
    with pytest.raises(DBAPIError, match="secret"):
        with app_engine.begin() as conn:
            conn.execute(text("SELECT secret FROM kotaro.books"))


def test_backup_role_only_sees_ciphertext(config, make_user, make_book):
    user = make_user()
    book = make_book(user, secret="lo que un respaldo robado no debe mostrar")
    engine = create_engine(URL.create(
        "postgresql+psycopg", username="kotaro_backup", password=os.environ["BACKUP_DB_PASSWORD"],
        host=config.db_host, port=config.db_port, database=config.db_name))
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT * FROM kotaro.books WHERE id = :i"), {"i": book["id"]}).one()
    finally:
        engine.dispose()
    dump = b"".join(bytes(v) if isinstance(v, (bytes, memoryview)) else str(v).encode() for v in row)
    assert b"respaldo robado" not in dump


def test_ciphertext_size_is_bounded(owner_engine, make_user):
    user = make_user()
    with pytest.raises(DBAPIError, match="books_secret_enc_ck"):
        with owner_engine.begin() as conn:
            conn.execute(text("INSERT INTO kotaro.books (owner_id, title, secret_enc) "
                              "VALUES (:o, 'x', decode('00', 'hex'))"), {"o": user.id})
