"""Fase 12: panel del administrador, términos públicos, «miembro desde», exportación y recursos sin borrar."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError


def _problem(r, status, code=None):
    assert r.status_code == status, (r.status_code, r.get_json())
    if code:
        assert r.get_json()["code"] == code, r.get_json()
    return r.get_json()


class TestAdminAccess:
    @pytest.mark.parametrize("path", ["/admin/stats", "/admin/audit-log"])
    def test_analyst_is_forbidden(self, api, make_account, path):
        token = api.token(make_account())
        _problem(api.get(path, token=token), 403)
        _problem(api.get(path), 401)

    def test_admin_cannot_get_a_session_without_the_second_factor(self, api, make_account):
        admin = make_account(role="admin")
        r = api.post("/auth/login", {"username": admin.username, "password": admin.password})
        assert "access_token" not in (r.get_json() or {})

    def test_database_refuses_the_audit_log_to_a_non_admin(self, app_engine, make_account):
        """Defensa en profundidad: aunque la API se equivocara, la BD no entrega la bitácora a un analista."""
        user = make_account()
        with app_engine.connect() as c:
            c.execute(text("SELECT set_config('app.user_id', :u, false)"), {"u": str(user.id)})
            with pytest.raises(DBAPIError, match="Solo un administrador"):
                c.execute(text("SELECT * FROM platform.admin_audit_log(10, NULL, NULL, NULL, NULL)")).all()
            c.rollback()
            with pytest.raises(DBAPIError):
                c.execute(text("SELECT count(*) FROM platform.security_events")).all()


class TestAdminPanel:
    def test_stats(self, api, make_account):
        admin = make_account(role="admin")
        token = api.token(admin)
        api.post("/projects", {"name": "x", "base_url": "https://stats.example.com"}, token=api.token(make_account()))
        body = api.get("/admin/stats?days=7", token=token).get_json()
        assert body["days"] == 7 and body["totals"]["projects_created"] >= 1
        assert set(body["totals"]) == {"new_users", "deleted_accounts", "projects_created", "runs_started",
                                       "runs_cancelled", "runs_failed"}
        assert all(set(f) >= {"module", "owasp", "severity", "detected"} for f in body["findings"])
        _problem(api.get("/admin/stats?days=0", token=token), 422)
        _problem(api.get("/admin/stats?days=x", token=token), 422)

    def test_audit_log_pagination_filters_and_masked_ip(self, api, make_account):
        admin = make_account(role="admin")
        token = api.token(admin)
        victim = make_account()
        for _ in range(3):
            api.post("/auth/login", {"username": victim.username, "password": "incorrecta-123456"}, ip="203.0.113.77")
        page = api.get("/admin/audit-log?limit=2&event_type=login_failed", token=token).get_json()
        assert len(page["items"]) == 2 and page["next_before_id"] == page["items"][-1]["id"]
        assert all(e["event_type"] == "login_failed" for e in page["items"])
        nxt = api.get(f"/admin/audit-log?limit=2&event_type=login_failed&before_id={page['next_before_id']}",
                      token=token).get_json()
        assert all(e["id"] < page["next_before_id"] for e in nxt["items"])
        mine = api.get(f"/admin/audit-log?user_id={victim.id}&event_type=login_failed", token=token).get_json()["items"]
        assert len(mine) == 3 and {e["ip_block"] for e in mine} == {"203.0.113.0/24"}
        assert "203.0.113.77" not in str(mine)
        for bad in ("before_id=x", "user_id=nope", "since=ayer", "event_type=a;b", "limit=500"):
            _problem(api.get(f"/admin/audit-log?{bad}", token=token), 422)

    def test_admin_sees_no_projects(self, api, make_account):
        api.post("/projects", {"name": "ajeno", "base_url": "https://ajeno.example.com"}, token=api.token(make_account()))
        token = api.token(make_account(role="admin"))
        assert api.get("/projects", token=token).get_json()["items"] == []


class TestFrontendNeeds:
    def test_public_terms_and_member_since(self, api, make_account):
        r = api.get("/terms")
        assert r.status_code == 200 and r.get_json()["current_version"]
        me = api.get("/me", token=api.token(make_account())).get_json()
        assert me["created_at"] and "T" in me["created_at"]
