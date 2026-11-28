"""Pruebas funcionales: la API endurecida sigue haciendo su trabajo.

Demuestran que el hardening no rompió la API y que se respeta el contrato de
VAmPI (mismos nombres de campo), para que la misma colección de Newman sirva
en las dos versiones.
"""

from __future__ import annotations

import uuid

from .conftest import Api


def test_health(api):
    r = api.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


class TestRegister:
    def test_register_ok_with_vampi_contract(self, api, db_scalar):
        username = f"n{uuid.uuid4().hex[:10]}"
        r = api.post(
            "/users/v1/register",
            {"username": username, "email": f"{username}@example.com", "password": "Una-Contraseña-Larga-1"},
        )
        assert r.status_code == 200
        assert r.get_json() == {
            "message": "Successfully registered. Login to receive an auth token.",
            "status": "success",
        }
        assert db_scalar("SELECT role FROM kotaro.users WHERE username = :u", u=username) == "user"
        assert db_scalar(
            "SELECT password_hash LIKE '$argon2id$%' FROM kotaro.users WHERE username = :u", u=username
        )

    def test_registered_user_can_login(self, api):
        username = f"n{uuid.uuid4().hex[:10]}"
        pw = "Otra-Contraseña-Larga-2"
        api.post("/users/v1/register", {"username": username, "email": f"{username}@example.com", "password": pw})
        r = api.post("/users/v1/login", {"username": username, "password": pw})
        assert r.status_code == 200


class TestLogin:
    def test_login_returns_vampi_fields_and_refresh(self, api, make_user):
        r = api.login(make_user())
        data = r.get_json()
        assert r.status_code == 200
        assert data["status"] == "success"
        assert data["message"] == "Successfully logged in."
        assert data["auth_token"] and data["refresh_token"]
        assert data["token_type"] == "Bearer"

    def test_login_is_case_insensitive(self, api, make_user):
        user = make_user()
        assert api.login(user, headers={}).status_code == 200
        r = api.post("/users/v1/login", {"username": user.username.upper(), "password": user.password})
        assert r.status_code == 200

    def test_me(self, api, make_user):
        user = make_user()
        r = api.get("/me", token=api.token(user))
        assert r.status_code == 200
        assert r.get_json() == {
            "data": {"username": user.username, "email": user.email, "role": "user", "admin": False,
                     "mfa_enabled": False},
            "status": "success",
        }


class TestRefresh:
    def test_refresh_returns_new_pair(self, api, make_user):
        tokens = api.tokens(make_user())
        r = api.post("/auth/refresh", {"refresh_token": tokens["refresh_token"]})
        assert r.status_code == 200
        new = r.get_json()
        assert new["refresh_token"] != tokens["refresh_token"]
        assert api.get("/me", token=new["auth_token"]).status_code == 200

    def test_logout(self, api, make_user):
        tokens = api.tokens(make_user())
        assert api.post("/auth/logout", {"refresh_token": tokens["refresh_token"]}).status_code == 204


class TestBooks:
    def test_add_list_and_get_own_book(self, api, make_user):
        user = make_user()
        token = api.token(user)
        r = api.post("/books/v1", {"book_title": "Mi libro", "secret": "mi secreto"}, token=token)
        assert r.status_code == 200
        assert r.get_json() == {"message": "Book has been added.", "status": "success"}

        listing = api.get("/books/v1", token=token).get_json()
        assert listing["Books"] == [{"book_title": "Mi libro", "user": user.username}]
        assert listing["total"] == 1

        book = api.get("/books/v1/Mi libro", token=token).get_json()
        assert book == {"book_title": "Mi libro", "owner": user.username, "secret": "mi secreto"}

    def test_same_title_for_different_owners(self, api, make_user):
        a, b = make_user(), make_user()
        ta, tb = api.token(a), api.token(b)
        assert api.post("/books/v1", {"book_title": "Común", "secret": "de a"}, token=ta).status_code == 200
        assert api.post("/books/v1", {"book_title": "Común", "secret": "de b"}, token=tb).status_code == 200
        assert api.get("/books/v1/Común", token=ta).get_json()["secret"] == "de a"
        assert api.get("/books/v1/Común", token=tb).get_json()["secret"] == "de b"

    def test_duplicate_title_same_owner_is_conflict(self, api, make_user):
        token = api.token(make_user())
        api.post("/books/v1", {"book_title": "Repetido", "secret": "1"}, token=token)
        assert api.post("/books/v1", {"book_title": "Repetido", "secret": "2"}, token=token).status_code == 409

    def test_pagination(self, api, make_user, make_book):
        user = make_user()
        for i in range(5):
            make_book(user, title=f"p-{i}")
        token = api.token(user)
        page = api.get("/books/v1?page=2&size=2", token=token).get_json()
        assert [b["book_title"] for b in page["Books"]] == ["p-2", "p-3"]
        assert (page["page"], page["size"], page["total"]) == (2, 2, 5)


class TestUsers:
    def test_list_users_only_usernames(self, api, make_user):
        token = api.token(make_user())
        data = api.get("/users/v1?size=50", token=token).get_json()
        assert data["users"] and all(set(u) == {"username"} for u in data["users"])

    def test_get_own_user(self, api, make_user):
        user = make_user()
        r = api.get(f"/users/v1/{user.username}", token=api.token(user))
        assert r.status_code == 200
        assert r.get_json()["email"] == user.email

    def test_admin_reads_any_user(self, api, make_user):
        admin, other = make_user("admin"), make_user()
        r = api.get(f"/users/v1/{other.username}", token=api.token(admin))
        assert r.status_code == 200 and r.get_json()["username"] == other.username

    def test_admin_missing_user_is_404(self, api, make_user):
        assert api.get("/users/v1/no_existe_xyz", token=api.token(make_user("admin"))).status_code == 404

    def test_update_own_email(self, api, make_user, db_scalar):
        user = make_user()
        new_email = f"nuevo-{user.username}@example.com"
        r = api.put(f"/users/v1/{user.username}/email", {"email": new_email}, token=api.token(user))
        assert r.status_code == 204
        assert db_scalar("SELECT email FROM kotaro.users WHERE id = :i", i=user.id) == new_email

    def test_update_email_to_taken_one_is_conflict(self, api, make_user):
        a, b = make_user(), make_user()
        r = api.put(f"/users/v1/{a.username}/email", {"email": b.email.upper()}, token=api.token(a))
        assert r.status_code == 409

    def test_change_own_password(self, api, make_user):
        user = make_user()
        new = "Contraseña-Nueva-Segura-9"
        r = api.put(
            f"/users/v1/{user.username}/password",
            {"current_password": user.password, "password": new},
            token=api.token(user),
        )
        assert r.status_code == 204
        assert api.login(user).status_code == 401
        assert api.login(user, new).status_code == 200

    def test_admin_deletes_user(self, api, make_user, db_scalar):
        admin, victim = make_user("admin"), make_user()
        r = api.delete(f"/users/v1/{victim.username}", token=api.token(admin))
        assert r.status_code == 200
        assert r.get_json() == {"message": "User deleted.", "status": "success"}
        assert db_scalar("SELECT count(*) FROM kotaro.users WHERE id = :i", i=victim.id) == 0

    def test_delete_missing_user_is_404(self, api, make_user):
        assert api.delete("/users/v1/no_existe_xyz", token=api.token(make_user("admin"))).status_code == 404


def test_each_client_gets_its_own_ip(client):
    assert Api(client).ip != Api(client).ip
