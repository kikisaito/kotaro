"""Fase 1: las reglas que garantiza la base de datos (docs/plataforma/modelo-datos.md, sección 5).

Cada prueba ataca una regla directamente en SQL, como lo haría una API con un
bug: la BD debe rechazarlo por sí misma. Los datos se crean con nombres
únicos; las pruebas no dependen del orden.
"""

from __future__ import annotations

import json
import secrets
import uuid

import pytest
from argon2 import PasswordHasher
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

_hash = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash("contraseña-de-prueba")


# --- Ayudas -----------------------------------------------------------------------

def _sql(engine, sql, params=None, user=None):
    """Una transacción; con user, como la API con RLS (app.user_id)."""
    with engine.begin() as conn:
        if user is not None:
            conn.execute(text("SELECT set_config('app.user_id', :u, true)"), {"u": str(user)})
        return conn.execute(text(sql), params or {})


def _fails(engine, sql, params=None, user=None, match=None):
    with pytest.raises(DBAPIError, match=match):
        _sql(engine, sql, params, user)


@pytest.fixture
def make_user(owner_engine):
    def _make(role="analyst", terms=True):
        name = f"u{uuid.uuid4().hex[:12]}"
        mfa = role == "admin"
        return _sql(owner_engine, """
            INSERT INTO platform.users (username, email, password_hash, role, terms_accepted_at, terms_version,
                                        totp_secret, mfa_enabled_at)
            VALUES (:n, :e, :h, :r, CASE WHEN :t THEN now() END, CASE WHEN :t THEN 'v1' END,
                    CASE WHEN :m THEN '\\x00'::bytea END, CASE WHEN :m THEN now() END)
            RETURNING id""", {"n": name, "e": f"{name}@example.com", "h": _hash, "r": role, "t": terms, "m": mfa}
        ).scalar_one()
    return _make


@pytest.fixture
def make_project(app_engine):
    def _make(owner, host=None, is_lab=False):
        host = host or f"api-{uuid.uuid4().hex[:8]}.example.com"
        return _sql(app_engine, """
            INSERT INTO platform.projects (owner_id, name, base_url, host, is_lab, verification_code)
            VALUES (:o, 'Mi API', :u, :h, :l, :c) RETURNING id""",
            {"o": owner, "u": f"https://{host}", "h": host, "l": is_lab, "c": secrets.token_urlsafe(32)},
            user=owner).scalar_one()
    return _make


@pytest.fixture
def project(make_user, make_project):
    owner = make_user()
    return owner, make_project(owner)


def _anonymous(engine, owner, project_id):
    return _sql(engine, "SELECT id FROM platform.identities WHERE project_id = :p AND auth_type = 'none'",
                {"p": project_id}, user=owner).scalar_one()


def _run(app_engine, owner, project_id):
    return _sql(app_engine, "INSERT INTO platform.runs (project_id, created_by, config) "
                            "VALUES (:p, :o, '{\"modules\": [\"configuration\"]}') RETURNING id",
                {"p": project_id, "o": owner}, user=owner).scalar_one()


def _finish(worker_engine, run_id, status="completed", reason="normal"):
    _sql(worker_engine, "UPDATE platform.runs SET status = 'running', started_at = now(), claimed_by = 'w1' "
                        "WHERE id = :r", {"r": run_id})
    _sql(worker_engine, "UPDATE platform.runs SET status = :s, end_reason = :e, finished_at = now() WHERE id = :r",
         {"s": status, "e": reason, "r": run_id})


def _finding(worker_engine, project_id, identity_id, run_id, ftype="configuration.missing_header.hsts"):
    return _sql(worker_engine, """
        INSERT INTO platform.findings (project_id, module, finding_type, identity_id, severity, title,
                                       first_run_id, last_run_id)
        VALUES (:p, split_part(:t, '.', 1), :t, :i, 'medium', 'Falta HSTS', :r, :r) RETURNING id""",
        {"p": project_id, "t": ftype, "i": identity_id, "r": run_id}).scalar_one()


# --- Cuentas ------------------------------------------------------------------------

class TestAccounts:
    def test_plaintext_password_is_rejected(self, owner_engine):
        _fails(owner_engine, "INSERT INTO platform.users (username, email, password_hash) "
                             "VALUES ('plano', 'plano@example.com', 'secreto-en-claro-123456789')",
               match="users_password_hash_ck")

    def test_admin_without_mfa_is_rejected(self, owner_engine):
        _fails(owner_engine, "INSERT INTO platform.users (username, email, password_hash, role) "
                             "VALUES ('adminsinmfa', 'a@example.com', :h, 'admin')", {"h": _hash}, match="MFA")

    def test_app_cannot_promote_itself(self, app_engine, make_user):
        user = make_user()
        _fails(app_engine, "UPDATE platform.users SET role = 'admin' WHERE id = :u", {"u": user})

    def test_reuse_contains_the_whole_account(self, app_engine, owner_engine, make_user):
        user = make_user()
        fam1, fam2, old, new = (uuid.uuid4() for _ in range(4))
        with owner_engine.begin() as c:
            for jti, fam in ((old, fam1), (uuid.uuid4(), fam2)):
                c.execute(text("INSERT INTO platform.refresh_tokens (id, user_id, family_id, token_hash, expires_at) "
                               "VALUES (:j, :u, :f, repeat('a', 64), now() + interval '1 day')"),
                          {"j": jti, "u": user, "f": fam})
        rotate = ("SELECT result FROM platform.rotate_refresh_token(:o, repeat('a', 64), :n, repeat('b', 64), "
                  "now() + interval '1 day')")
        assert _sql(app_engine, rotate, {"o": old, "n": new}).scalar_one() == "ok"
        assert _sql(app_engine, rotate, {"o": old, "n": uuid.uuid4()}).scalar_one() == "reuse"
        with owner_engine.connect() as c:
            alive = c.execute(text("SELECT count(*) FROM platform.refresh_tokens WHERE user_id = :u "
                                   "AND revoked_at IS NULL"), {"u": user}).scalar_one()
            cut = c.execute(text("SELECT sessions_valid_after FROM platform.users WHERE id = :u"), {"u": user}).scalar_one()
        assert alive == 0 and cut is not None  # las dos familias, y los access tokens

    def test_last_admin_cannot_be_removed(self, owner_engine, make_user):
        # Sin depender de cuántos admins dejaron otras pruebas: en una transacción
        # que se deshace, se degrada a los demás y se intenta borrar al último.
        admin = make_user(role="admin")
        with owner_engine.connect() as conn:
            tx = conn.begin()
            conn.execute(text("UPDATE platform.users SET role = 'analyst' WHERE role = 'admin' AND id <> :a"),
                         {"a": admin})
            with pytest.raises(DBAPIError, match="último administrador"):
                with conn.begin_nested():
                    conn.execute(text("DELETE FROM platform.users WHERE id = :a"), {"a": admin})
            tx.rollback()

    def test_account_deletion_leaves_a_trace_without_personal_data(self, owner_engine, make_user):
        user = make_user()
        _sql(owner_engine, "DELETE FROM platform.users WHERE id = :u", {"u": user})
        with owner_engine.connect() as c:
            detail = c.execute(text("SELECT detail FROM platform.security_events WHERE event_type = 'account_deleted' "
                                    "AND user_id = :u"), {"u": user}).scalar_one()
        assert detail == {"role": "analyst"}


class TestAuditLog:
    @pytest.mark.parametrize("sql", ["UPDATE platform.security_events SET path = 'x'",
                                     "DELETE FROM platform.security_events",
                                     "TRUNCATE platform.security_events"])
    def test_append_only_even_for_the_owner(self, owner_engine, sql):
        _sql(owner_engine, "INSERT INTO platform.security_events (event_type) VALUES ('login_failed')")
        _fails(owner_engine, sql, match="solo inserción")

    def test_unknown_event_types_are_rejected(self, app_engine):
        _fails(app_engine, "INSERT INTO platform.security_events (event_type) VALUES ('lo_que_sea')")

    def test_app_and_worker_cannot_read_it(self, app_engine, worker_engine):
        for engine in (app_engine, worker_engine):
            _fails(engine, "SELECT count(*) FROM platform.security_events")

    def test_purge_keeps_the_minimum_retention(self, owner_engine):
        _fails(owner_engine, "SELECT platform.purge_security_events(interval '30 days')", match="retención mínima")


# --- Proyectos -------------------------------------------------------------------------

class TestProjects:
    def test_terms_are_required(self, make_user, make_project):
        with pytest.raises(DBAPIError, match="términos de uso"):
            make_project(make_user(terms=False))

    def test_every_project_gets_its_anonymous_identity(self, app_engine, project):
        owner, pid = project
        assert _anonymous(app_engine, owner, pid)

    def test_anonymous_identity_cannot_be_deleted_or_duplicated(self, app_engine, project):
        owner, pid = project
        _fails(app_engine, "UPDATE platform.identities SET deleted_at = now() WHERE project_id = :p AND auth_type = 'none'",
               {"p": pid}, user=owner, match="id_anon_ck")
        _fails(app_engine, "INSERT INTO platform.identities (project_id, name, auth_type) VALUES (:p, 'Otra', 'none')",
               {"p": pid}, user=owner, match="id_one_anonymous_uk")

    def test_changing_the_host_loses_the_verification(self, app_engine, project):
        owner, pid = project
        _sql(app_engine, "UPDATE platform.projects SET verification_status = 'verified', verification_method = 'dns', "
                         "verified_at = now(), verified_host = host WHERE id = :p", {"p": pid}, user=owner)
        _sql(app_engine, "UPDATE platform.projects SET host = 'otro.example.com', base_url = 'https://otro.example.com' "
                         "WHERE id = :p", {"p": pid}, user=owner)
        row = _sql(app_engine, "SELECT verification_status, verified_host FROM platform.projects WHERE id = :p",
                   {"p": pid}, user=owner).one()
        assert tuple(row) == ("pending", None)

    def test_verified_requires_the_current_host(self, app_engine, project):
        owner, pid = project
        _fails(app_engine, "UPDATE platform.projects SET verification_status = 'verified', verification_method = 'file', "
                           "verified_at = now(), verified_host = 'otro.example.com' WHERE id = :p",
               {"p": pid}, user=owner, match="projects_verified_ck")

    def test_lab_verification_only_for_lab_projects(self, app_engine, make_user, make_project):
        owner = make_user()
        normal, lab = make_project(owner), make_project(owner, host="vampi-vulnerable:5000", is_lab=True)
        verify = ("UPDATE platform.projects SET verification_status = 'verified', verification_method = :m, "
                  "verified_at = now(), verified_host = host WHERE id = :p")
        _fails(app_engine, verify, {"m": "lab", "p": normal}, user=owner, match="projects_lab_ck")
        _fails(app_engine, verify, {"m": "file", "p": lab}, user=owner, match="projects_lab_method_ck")
        _sql(app_engine, verify, {"m": "lab", "p": lab}, user=owner)

    def test_owner_cannot_be_changed(self, app_engine, owner_engine, make_user, project):
        owner, pid = project
        _fails(owner_engine, "UPDATE platform.projects SET owner_id = :o WHERE id = :p",
               {"o": make_user(), "p": pid}, match="inmutables")

    def test_contract_versions_are_numbered_and_immutable(self, app_engine, project):
        owner, pid = project
        add = ("INSERT INTO platform.contract_versions (project_id, document, source, format, openapi_version, sha256) "
               "VALUES (:p, 'x', 'file', 'json', '3.0.3', repeat('c', 64)) RETURNING number")
        assert [_sql(app_engine, add, {"p": pid}, user=owner).scalar_one() for _ in range(2)] == [1, 2]
        _fails(app_engine, "UPDATE platform.contract_versions SET format = 'yaml' WHERE project_id = :p",
               {"p": pid}, user=owner)

    def test_owner_policy_requires_the_owner_field(self, app_engine, project):
        owner, pid = project
        op = _sql(app_engine, "INSERT INTO platform.operations (project_id, method, normalized_path) "
                              "VALUES (:p, 'GET', '/orders/{}') RETURNING id", {"p": pid}, user=owner).scalar_one()
        _fails(app_engine, "UPDATE platform.operations SET policy = 'owner_only', confirmed_at = now() WHERE id = :o",
               {"o": op}, user=owner, match="op_owner_field_ck")
        _fails(app_engine, "INSERT INTO platform.operations (project_id, method, normalized_path) "
                           "VALUES (:p, 'GET', '/orders/{}')", {"p": pid}, user=owner, match="op_identity_uk")

    def test_identity_credentials_are_required_and_dropped_on_delete(self, app_engine, project):
        owner, pid = project
        _fails(app_engine, "INSERT INTO platform.identities (project_id, name, auth_type) VALUES (:p, 'A', 'bearer')",
               {"p": pid}, user=owner, match="id_credential_ck")
        ident = _sql(app_engine, "INSERT INTO platform.identities (project_id, name, auth_type, encrypted_credential, "
                                 "key_version, credential_suffix) VALUES (:p, 'A', 'bearer', '\\x01', 1, 'abcd') RETURNING id",
                     {"p": pid}, user=owner).scalar_one()
        _fails(app_engine, "UPDATE platform.identities SET deleted_at = now() WHERE id = :i", {"i": ident},
               user=owner, match="id_credential_ck")  # borrar sin quitar la credencial no se puede
        _sql(app_engine, "UPDATE platform.identities SET deleted_at = now(), encrypted_credential = NULL, "
                         "key_version = NULL, credential_suffix = NULL WHERE id = :i", {"i": ident}, user=owner)


# --- Aislamiento entre usuarios ----------------------------------------------------------

class TestIsolation:
    def test_another_user_sees_nothing(self, app_engine, make_user, project):
        owner, pid = project
        intruder = make_user()
        for table in ("projects", "identities", "operations", "runs", "findings"):
            col = "id" if table == "projects" else "project_id"
            assert _sql(app_engine, f"SELECT count(*) FROM platform.{table} WHERE {col} = :p",  # nosec: tabla fija
                        {"p": pid}, user=intruder).scalar_one() == 0

    def test_without_app_user_id_nothing_is_visible(self, app_engine, project):
        assert _sql(app_engine, "SELECT count(*) FROM platform.projects").scalar_one() == 0

    def test_cannot_write_into_a_foreign_project(self, app_engine, make_user, project):
        owner, pid = project
        intruder = make_user()
        _fails(app_engine, "INSERT INTO platform.operations (project_id, method, normalized_path) "
                           "VALUES (:p, 'GET', '/x')", {"p": pid}, user=intruder, match="row-level security")
        assert _sql(app_engine, "UPDATE platform.projects SET name = 'robado' WHERE id = :p",
                    {"p": pid}, user=intruder).rowcount == 0

    def test_admin_sees_no_project_content(self, app_engine, make_user, project):
        admin = make_user(role="admin")
        assert _sql(app_engine, "SELECT count(*) FROM platform.projects", user=admin).scalar_one() == 0

    def test_composite_keys_block_cross_project_references(self, owner_engine, app_engine, make_user, make_project):
        # Ni siquiera el dueño del esquema (sin RLS) puede ligar filas de proyectos distintos.
        owner = make_user()
        p1, p2 = make_project(owner), make_project(owner)
        other_identity = _anonymous(app_engine, owner, p2)
        _fails(owner_engine, "INSERT INTO platform.resources (project_id, identity_id, resource_type, value, source) "
                             "VALUES (:p, :i, 'orders', '1', 'manual')", {"p": p1, "i": other_identity},
               match="rs_identity_fk")


# --- Ejecuciones ------------------------------------------------------------------------------

class TestRuns:
    def test_one_active_run_per_project(self, app_engine, project):
        owner, pid = project
        _run(app_engine, owner, pid)
        with pytest.raises(IntegrityError, match="runs_one_active_uk"):
            _run(app_engine, owner, pid)

    def test_runs_are_numbered(self, app_engine, worker_engine, project):
        owner, pid = project
        first = _run(app_engine, owner, pid)
        _finish(worker_engine, first)
        _run(app_engine, owner, pid)
        assert _sql(app_engine, "SELECT array_agg(number ORDER BY number) FROM platform.runs WHERE project_id = :p",
                    {"p": pid}, user=owner).scalar_one() == [1, 2]

    def test_invalid_transitions_are_rejected(self, app_engine, worker_engine, project):
        owner, pid = project
        run = _run(app_engine, owner, pid)
        _fails(worker_engine, "UPDATE platform.runs SET status = 'completed', end_reason = 'normal', finished_at = now() "
                              "WHERE id = :r", {"r": run}, match="no válida")  # queued -> completed

    def test_a_finished_run_is_frozen(self, app_engine, worker_engine, project):
        owner, pid = project
        run = _run(app_engine, owner, pid)
        _finish(worker_engine, run)
        _fails(worker_engine, "UPDATE platform.runs SET requests_sent = 99 WHERE id = :r", {"r": run}, match="terminada")

    def test_end_reason_must_match_the_status(self, app_engine, worker_engine, project):
        owner, pid = project
        run = _run(app_engine, owner, pid)
        _sql(worker_engine, "UPDATE platform.runs SET status = 'running', started_at = now(), claimed_by = 'w' "
                            "WHERE id = :r", {"r": run})
        _fails(worker_engine, "UPDATE platform.runs SET status = 'completed', end_reason = 'worker_lost', "
                              "finished_at = now() WHERE id = :r", {"r": run}, match="runs_end_reason_ck")

    def test_config_is_immutable(self, app_engine, owner_engine, project):
        owner, pid = project
        run = _run(app_engine, owner, pid)
        _fails(owner_engine, "UPDATE platform.runs SET config = '{}' WHERE id = :r", {"r": run}, match="inmutable")

    def test_worker_cannot_create_runs_and_app_cannot_fake_progress(self, app_engine, worker_engine, project):
        owner, pid = project
        _fails(worker_engine, "INSERT INTO platform.runs (project_id, created_by, config) VALUES (:p, :o, '{}')",
               {"p": pid, "o": owner}, match="permission denied")
        run = _run(app_engine, owner, pid)
        _fails(app_engine, "UPDATE platform.runs SET cells_evaluated = 10 WHERE id = :r", {"r": run},
               user=owner, match="permission denied")


# --- Hallazgos ---------------------------------------------------------------------------------

class TestFindings:
    @pytest.fixture
    def ctx(self, app_engine, worker_engine, project):
        owner, pid = project
        run = _run(app_engine, owner, pid)
        _finish(worker_engine, run)
        return owner, pid, run, _anonymous(app_engine, owner, pid)

    def test_only_catalog_types(self, worker_engine, ctx):
        owner, pid, run, anon = ctx
        with pytest.raises(IntegrityError, match="finding_type"):
            _finding(worker_engine, pid, anon, run, ftype="configuration.inventado")

    def test_one_finding_per_fingerprint(self, worker_engine, ctx):
        owner, pid, run, anon = ctx
        _finding(worker_engine, pid, anon, run)
        with pytest.raises(IntegrityError, match="fd_fingerprint_uk"):
            _finding(worker_engine, pid, anon, run)

    def test_accepting_requires_a_justification(self, app_engine, worker_engine, ctx):
        owner, pid, run, anon = ctx
        f = _finding(worker_engine, pid, anon, run)
        _fails(app_engine, "UPDATE platform.findings SET status = 'accepted', dismissal_reason = 'accepted_risk' "
                           "WHERE id = :f", {"f": f}, user=owner, match="fd_accepted_ck")
        _sql(app_engine, "UPDATE platform.findings SET status = 'accepted', dismissal_reason = 'false_positive', "
                         "justification = 'Lo cubre el WAF corporativo' WHERE id = :f", {"f": f}, user=owner)

    def test_state_machine(self, worker_engine, ctx):
        owner, pid, run, anon = ctx
        f = _finding(worker_engine, pid, anon, run)
        move = "UPDATE platform.findings SET status = :s, resolution_reason = :r, resolved_at = :t WHERE id = :f"
        _fails(worker_engine, move, {"s": "regression", "r": None, "t": None, "f": f}, match="no válida")  # new -> regression
        _sql(worker_engine, move, {"s": "resolved", "r": "not_detected", "t": "2026-11-28", "f": f})
        _sql(worker_engine, move, {"s": "regression", "r": None, "t": None, "f": f})

    def test_history_is_append_only(self, app_engine, worker_engine, ctx):
        owner, pid, run, anon = ctx
        f = _finding(worker_engine, pid, anon, run)
        _sql(worker_engine, "INSERT INTO platform.finding_events (project_id, finding_id, to_status, reason, run_id) "
                            "VALUES (:p, :f, 'new', 'detected', :r)", {"p": pid, "f": f, "r": run})
        _fails(app_engine, "UPDATE platform.finding_events SET reason = 'reverted' WHERE finding_id = :f",
               {"f": f}, user=owner)

    def test_worker_cannot_delete_findings(self, worker_engine, ctx):
        owner, pid, run, anon = ctx
        f = _finding(worker_engine, pid, anon, run)
        _fails(worker_engine, "DELETE FROM platform.findings WHERE id = :f", {"f": f}, match="permission denied")

    def test_protection_package_needs_a_completed_run(self, app_engine, worker_engine, ctx):
        owner, pid, run, anon = ctx
        pkg = ("INSERT INTO platform.protection_packages (project_id, run_id, template_version, sha256, created_by) "
               "VALUES (:p, :r, '1', repeat('d', 64), :o)")
        _sql(app_engine, pkg, {"p": pid, "r": run, "o": owner}, user=owner)
        cancelled = _run(app_engine, owner, pid)
        _sql(app_engine, "UPDATE platform.runs SET status = 'cancelled', end_reason = 'cancelled_by_user', "
                         "finished_at = now() WHERE id = :r", {"r": cancelled}, user=owner)
        _fails(app_engine, pkg, {"p": pid, "r": cancelled, "o": owner}, user=owner, match="completada")


# --- Catálogo y borrado -------------------------------------------------------------------------

def test_catalog_is_seeded_and_consistent(owner_engine):
    with owner_engine.connect() as c:
        rows = c.execute(text("SELECT code, module, recommendation, reference_links FROM platform.finding_types")).all()
    assert len(rows) == 24
    modules = {r.module for r in rows}
    assert modules == {"authentication", "configuration", "object_access", "function_access", "properties",
                       "resource_consumption", "sql_injection", "zap", "nuclei"}
    assert all(r.code.startswith(r.module + ".") and len(r.recommendation) > 50 and r.reference_links for r in rows)


def test_deleting_an_account_removes_its_projects_but_not_the_metrics(owner_engine, app_engine, worker_engine,
                                                                      make_user, make_project):
    owner = make_user()
    pid = make_project(owner)
    run = _run(app_engine, owner, pid)
    _finish(worker_engine, run)
    metric = _sql(worker_engine, "INSERT INTO platform.finding_metrics (week, module, owasp_category, severity) "
                                 "VALUES (date_trunc('week', now())::date, 'configuration', 'API8:2023', 'medium') "
                                 "RETURNING id").scalar_one()
    anon = _anonymous(app_engine, owner, pid)
    f = _finding(worker_engine, pid, anon, run)
    _sql(worker_engine, "UPDATE platform.findings SET metric_id = :m WHERE id = :f", {"m": metric, "f": f})
    # Un resultado y una ocurrencia que referencian la identidad, la ejecución y el
    # hallazgo: la cascada debe borrarlos en cualquier orden (fallo real de la fase 6).
    _sql(worker_engine, "INSERT INTO platform.results (project_id, run_id, module, identity_id, verdict) "
                        "VALUES (:p, :r, 'configuration', :i, 'fail')", {"p": pid, "r": run, "i": anon})
    _sql(worker_engine, "INSERT INTO platform.finding_occurrences (project_id, finding_id, run_id, severity, evidence) "
                        "VALUES (:p, :f, :r, 'medium', '{}')", {"p": pid, "f": f, "r": run})

    _sql(owner_engine, "DELETE FROM platform.users WHERE id = :u", {"u": owner})

    with owner_engine.connect() as c:
        for table in ("projects", "identities", "runs", "findings"):
            col = "id" if table == "projects" else "project_id"
            assert c.execute(text(f"SELECT count(*) FROM platform.{table} WHERE {col} = :p"),  # nosec: tabla fija
                             {"p": pid}).scalar_one() == 0
        assert c.execute(text("SELECT count(*) FROM platform.finding_metrics WHERE id = :m"), {"m": metric}).scalar_one() == 1


def test_evidence_size_is_bounded(worker_engine, app_engine, project):
    owner, pid = project
    run = _run(app_engine, owner, pid)
    _finish(worker_engine, run)
    f = _finding(worker_engine, pid, _anonymous(app_engine, owner, pid), run)
    huge = json.dumps({"body": "x" * 40000})
    _fails(worker_engine, "INSERT INTO platform.finding_occurrences (project_id, finding_id, run_id, severity, evidence) "
                          "VALUES (:p, :f, :r, 'medium', CAST(:e AS jsonb))", {"p": pid, "f": f, "r": run, "e": huge},
           match="fo_evidence_ck")
