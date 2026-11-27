"""Datos semilla de kotaro (paso 1.4 del plan).

Crea los usuarios de prueba alice (user), bob (user) y admin (admin), con dos
libros cada uno y secretos distintos, para probar BOLA: Alice no debe poder ver
los libros de Bob.

Es un script y no un endpoint (en VAmPI, /createdb es parte del problema).
Se conecta como kotaro_owner porque kotaro_app no puede escribir la columna
`role`, así que la API nunca podría crear un administrador.

Es idempotente: si los usuarios o libros ya existen, no los toca.

Uso:
    docker compose run --rm seed

Variables de entorno:
    DB_HOST, DB_PORT (5432), DB_NAME, DB_USER, DB_PASSWORD
    SEED_ALICE_PASSWORD, SEED_BOB_PASSWORD, SEED_ADMIN_PASSWORD
"""

from __future__ import annotations

import os
import re
import secrets
import sys

import psycopg
from argon2 import PasswordHasher

# Las mismas reglas que valida la API (paso 2.4) y la BD (CHECK).
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")
PASSWORD_MIN, PASSWORD_MAX = 12, 128

SEED_USERS = [
    # (username, email, rol, variable con la contraseña)
    ("alice", "alice@example.com", "user", "SEED_ALICE_PASSWORD"),
    ("bob", "bob@example.com", "user", "SEED_BOB_PASSWORD"),
    ("admin", "admin@example.com", "admin", "SEED_ADMIN_PASSWORD"),
]
BOOKS_PER_USER = 2


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if not value:
        sys.exit(f"Falta la variable de entorno {name}")
    return value


def seed_password(var: str) -> str:
    password = env(var)
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        sys.exit(f"{var} debe tener entre {PASSWORD_MIN} y {PASSWORD_MAX} caracteres")
    return password


def main() -> None:
    # Valida todo antes de tocar la BD.
    passwords = {}
    for username, _email, _role, var in SEED_USERS:
        if not USERNAME_RE.fullmatch(username):
            sys.exit(f"Username inválido en el seed: {username}")
        passwords[username] = seed_password(var)

    hasher = PasswordHasher()  # argon2id con los parámetros por defecto de argon2-cffi

    conninfo = {
        "host": env("DB_HOST"),
        "port": env("DB_PORT", "5432"),
        "dbname": env("DB_NAME"),
        "user": env("DB_USER"),
        "password": env("DB_PASSWORD"),
        "application_name": "kotaro-seed",
    }

    created_users = created_books = 0
    # Una sola transacción: o queda todo el seed, o nada.
    with psycopg.connect(**conninfo) as conn, conn.cursor() as cur:
        for username, email, role, _var in SEED_USERS:
            cur.execute(
                """
                INSERT INTO kotaro.users (username, email, password_hash, role)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (username) DO NOTHING
                RETURNING id
                """,
                (username, email, hasher.hash(passwords[username]), role),
            )
            if cur.rowcount:
                created_users += 1

            cur.execute("SELECT id FROM kotaro.users WHERE username = %s", (username,))
            (user_id,) = cur.fetchone()

            for n in range(1, BOOKS_PER_USER + 1):
                cur.execute(
                    """
                    INSERT INTO kotaro.books (owner_id, title, secret)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (owner_id, title) DO NOTHING
                    """,
                    (
                        user_id,
                        f"libro-{username}-{n}",
                        f"secreto {n} de {username}: {secrets.token_hex(8)}",
                    ),
                )
                created_books += cur.rowcount

        cur.execute("SELECT count(*) FROM kotaro.users")
        (total_users,) = cur.fetchone()
        cur.execute("SELECT count(*) FROM kotaro.books")
        (total_books,) = cur.fetchone()

    # Nunca se imprimen contraseñas ni hashes.
    print(
        f"Seed listo: {created_users} usuarios y {created_books} libros nuevos "
        f"(total en la BD: {total_users} usuarios, {total_books} libros)."
    )


if __name__ == "__main__":
    main()
