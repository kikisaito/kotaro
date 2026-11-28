"""Endpoints de libros con verificación de propiedad (paso 2.9; BOLA, API1).

Dos capas:
1. La API filtra siempre por owner_id = usuario del token.
2. La BD aplica Row-Level Security con app.user_id: aunque la capa 1 fallara,
   solo devuelve y deja escribir los libros de ese usuario.

Un libro de otro usuario responde 404, igual que uno inexistente: un 403
confirmaría que el recurso existe.
"""

from __future__ import annotations

from flask import Blueprint, g, jsonify
from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError

from ..db import get_session, set_rls_user
from ..errors import ApiError
from ..models import Book
from ..schemas import BookIn, PageParams
from ..security.decorators import require_auth
from ..validation import parse_json, parse_query

bp = Blueprint("books", __name__)

MAX_TITLE = 200


def _session_for_current_user():
    session = get_session()
    set_rls_user(session, g.current_user.id)
    return session


@bp.get("/books/v1")
@require_auth
def list_books():
    params = parse_query(PageParams)
    session = _session_for_current_user()
    owned = Book.owner_id == g.current_user.id
    total = session.scalar(select(func.count()).select_from(Book).where(owned))
    titles = session.scalars(
        select(Book.title)
        .where(owned)
        .order_by(Book.title)
        .limit(params.size)
        .offset((params.page - 1) * params.size)
    ).all()
    # Sin el campo secret en el listado.
    return jsonify(
        Books=[{"book_title": t, "user": g.current_user.username} for t in titles],
        page=params.page,
        size=params.size,
        total=total,
    )


@bp.post("/books/v1")
@require_auth
def add_book():
    data = parse_json(BookIn)  # extra="forbid": un "owner_id" en el body -> 422
    session = _session_for_current_user()
    try:
        session.execute(
            insert(Book).values(
                owner_id=g.current_user.id,  # del token, nunca del body
                title=data.book_title,
                secret=data.secret,
            )
        )
        session.commit()
    except IntegrityError:
        session.rollback()
        raise ApiError(409, "Ya tienes un libro con ese título") from None
    return jsonify(message="Book has been added.", status="success"), 200


@bp.get("/books/v1/<book_title>")
@require_auth
def get_book(book_title: str):
    # Un título imposible (demasiado largo o con NUL, que PostgreSQL no admite)
    # no puede existir: 404 sin ir a la BD.
    if len(book_title) > MAX_TITLE or "\x00" in book_title:
        raise ApiError(404)
    session = _session_for_current_user()
    book = session.scalar(
        select(Book).where(Book.title == book_title, Book.owner_id == g.current_user.id)
    )
    if book is None:
        # Mismo 404 si no existe o si es de otro usuario.
        raise ApiError(404)
    return jsonify(book_title=book.title, owner=g.current_user.username, secret=book.secret)
