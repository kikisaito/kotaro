"""Autorización por objeto y por función (API1 BOLA, API5, API9)."""

from __future__ import annotations

import uuid

import pytest

from .conftest import body_without_request_id


class TestBooksBola:
    def test_other_users_book_is_404_like_a_missing_one(self, api, make_user, make_book):
        alice, bob = make_user(), make_user()
        book = make_book(bob)
        token = api.token(alice)
        r_other = api.get(f"/books/v1/{book['title']}", token=token)
        r_missing = api.get("/books/v1/no-existe-este-libro", token=token)
        assert r_other.status_code == r_missing.status_code == 404
        assert body_without_request_id(r_other) == body_without_request_id(r_missing)
        assert book["secret"] not in r_other.get_data(as_text=True)

    def test_admin_does_not_see_other_users_books_either(self, api, make_user, make_book):
        admin, bob = make_user("admin"), make_user()
        book = make_book(bob)
        assert api.get(f"/books/v1/{book['title']}", token=api.token(admin)).status_code == 404

    def test_listing_only_shows_own_books_without_secret(self, api, make_user, make_book):
        alice, bob = make_user(), make_user()
        mine = make_book(alice)
        theirs = make_book(bob)
        r = api.get("/books/v1", token=api.token(alice))
        text = r.get_data(as_text=True)
        assert [b["book_title"] for b in r.get_json()["Books"]] == [mine["title"]]
        assert theirs["title"] not in text and "secret" not in text

    def test_owner_id_in_body_is_rejected(self, api, make_user):
        alice, bob = make_user(), make_user()
        r = api.post("/books/v1", {"book_title": "t", "secret": "s", "owner_id": str(bob.id)},
                     token=api.token(alice))
        assert r.status_code == 422

    def test_too_long_title_is_404(self, api, make_user):
        assert api.get("/books/v1/" + "x" * 201, token=api.token(make_user())).status_code == 404

    def test_books_require_auth(self, api):
        assert api.get("/books/v1").status_code == 401
        assert api.post("/books/v1", {"book_title": "t", "secret": "s"}).status_code == 401


class TestUsersBola:
    def test_cannot_read_other_user(self, api, make_user):
        alice, bob = make_user(), make_user()
        assert api.get(f"/users/v1/{bob.username}", token=api.token(alice)).status_code == 403

    def test_403_does_not_depend_on_existence(self, api, make_user):
        token = api.token(make_user())
        assert api.get("/users/v1/no_existe_xyz", token=token).status_code == 403

    def test_cannot_change_other_users_email(self, api, make_user, db_scalar):
        alice, bob = make_user(), make_user()
        r = api.put(f"/users/v1/{bob.username}/email", {"email": "pwned@example.com"}, token=api.token(alice))
        assert r.status_code == 403
        assert db_scalar("SELECT email FROM kotaro.users WHERE id = :i", i=bob.id) == bob.email

    def test_cannot_change_other_users_password(self, api, make_user):
        alice, bob = make_user(), make_user()
        r = api.put(f"/users/v1/{bob.username}/password",
                    {"current_password": alice.password, "password": "Robada-123456"}, token=api.token(alice))
        assert r.status_code == 403
        assert api.login(bob).status_code == 200

    def test_denied_access_is_logged(self, api, make_user, db_scalar):
        alice, bob = make_user(), make_user()
        api.get(f"/users/v1/{bob.username}", token=api.token(alice))
        assert db_scalar(
            "SELECT count(*) FROM kotaro.security_events WHERE event_type = 'access_denied' AND user_id = :u",
            u=alice.id,
        ) == 1

    @pytest.mark.parametrize("bad", ["a", "con espacio", "x" * 40, "a'or'1'='1"])
    def test_invalid_username_in_path(self, api, make_user, bad):
        assert api.get(f"/users/v1/{bad}", token=api.token(make_user("admin"))).status_code == 404


class TestAdminOnly:
    def test_user_cannot_delete(self, api, make_user, db_scalar):
        alice, bob = make_user(), make_user()
        assert api.delete(f"/users/v1/{bob.username}", token=api.token(alice)).status_code == 403
        assert db_scalar("SELECT count(*) FROM kotaro.users WHERE id = :i", i=bob.id) == 1

    def test_last_admin_cannot_be_deleted(self, api, make_user, owner_engine):
        from sqlalchemy import text

        admin = make_user("admin")
        token = api.token(admin)
        # Deja a este admin como el único (los demás pasan a user).
        with owner_engine.begin() as conn:
            conn.execute(text("UPDATE kotaro.users SET role = 'user' WHERE role = 'admin' AND id <> :i"),
                         {"i": admin.id})
        r = api.delete(f"/users/v1/{admin.username}", token=token)
        assert r.status_code == 409

    def test_deletion_is_logged(self, api, make_user, db_scalar):
        admin, victim = make_user("admin"), make_user()
        api.delete(f"/users/v1/{victim.username}", token=api.token(admin))
        assert db_scalar(
            "SELECT count(*) FROM kotaro.security_events "
            "WHERE event_type = 'user_deleted' AND detail->>'deleted_user_id' = :i",
            i=str(victim.id),
        ) == 1


class TestRemovedEndpoints:
    @pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE"])
    def test_debug_is_404_for_everyone(self, api, make_user, method):
        assert api.request(method, "/users/v1/_debug").status_code == 404
        assert api.request(method, "/users/v1/_debug", token=api.token(make_user("admin"))).status_code == 404

    def test_createdb_does_not_exist(self, api):
        assert api.get("/createdb").status_code == 404

    def test_list_users_requires_auth(self, api):
        assert api.get("/users/v1").status_code == 401


def test_random_uuid_paths_are_not_special(api, make_user):
    assert api.get(f"/books/v1/{uuid.uuid4()}", token=api.token(make_user())).status_code == 404
