"""Shipper de la bitácora al SIEM (app/siem_shipper.py, prioridad 7).

Corre contra la BD de pruebas real, conectado como kotaro_siem (el mismo rol
de solo lectura que en producción). El colector se reemplaza por una lista.
"""

from __future__ import annotations

import os

import psycopg
import pytest
from sqlalchemy import text

from app.siem_shipper import Shipper, http_sender


@pytest.fixture
def siem_connect(config):
    def _connect():
        return psycopg.connect(host=config.db_host, port=config.db_port, dbname=config.db_name,
                               user="kotaro_siem", password=os.environ["SIEM_DB_PASSWORD"])
    return _connect


class Collector:
    def __init__(self):
        self.records: list[dict] = []
        self.fail = False

    def __call__(self, records):
        if self.fail:
            raise OSError("colector caído")
        self.records.extend(records)

    def of(self, source, event_type=None):
        return [r for r in self.records if r["source"] == source
                and (event_type is None or r["event_type"] == event_type)]


@pytest.fixture
def shipper(siem_connect, db_scalar, tmp_path):
    collector = Collector()
    s = Shipper(siem_connect, collector, tmp_path / "cursor")
    # Solo los eventos que generen las pruebas, no los de toda la suite.
    s.cursor = db_scalar("SELECT coalesce(max(id), 0) FROM kotaro.security_events")
    s.collector = collector
    yield s
    s.close()


def _insert(owner_engine, event_type, user_id=None, ip="198.51.100.9", detail="{}"):
    with owner_engine.begin() as conn:
        return conn.execute(text(
            "INSERT INTO kotaro.security_events (event_type, user_id, ip, detail) "
            "VALUES (CAST(:t AS kotaro.security_event_type), :u, CAST(:ip AS inet), CAST(:d AS jsonb)) RETURNING id"),
            {"t": event_type, "u": user_id, "ip": ip, "d": detail}).scalar_one()


@pytest.fixture
def triggers_off(owner_engine):
    """Simula a un operador que desactiva la protección de la bitácora."""
    with owner_engine.begin() as conn:
        conn.execute(text("ALTER TABLE kotaro.security_events DISABLE TRIGGER USER"))
    try:
        yield
    finally:
        with owner_engine.begin() as conn:
            conn.execute(text("ALTER TABLE kotaro.security_events ENABLE TRIGGER USER"))


class TestShipping:
    def test_real_login_failures_are_shipped_with_account_and_ip(self, shipper, api, make_user):
        user = make_user()
        api.login(user, password="incorrecta-123456", ip="198.51.100.20")
        assert shipper.tick() >= 1

        failed = shipper.collector.of("bitacora", "login_failed")
        assert failed, shipper.collector.records
        event = failed[-1]
        assert event["target"] == user.username
        assert event["ip"] == "198.51.100.20"
        assert event["role"] == "user"
        assert event["time"].endswith("Z")
        # Solo estos campos salen de la BD hacia el SIEM: nada de hashes, emails ni MFA.
        assert set(event) == {"source", "time", "id", "event_type", "ip", "path", "user_id",
                              "target", "role", "detail"}

    def test_rate_limited_target_resolves_the_admin_role(self, shipper, owner_engine, make_user):
        admin = make_user(role="admin")
        _insert(owner_engine, "rate_limited", detail=f'{{"scope": "login-user", "target": "{admin.username}"}}')
        shipper.tick()
        event = shipper.collector.of("bitacora", "rate_limited")[-1]
        assert (event["target"], event["role"]) == (admin.username, "admin")

    def test_cursor_survives_a_restart_without_duplicates(self, shipper, siem_connect, owner_engine, tmp_path):
        first = _insert(owner_engine, "login_failed")
        shipper.tick()
        assert shipper.cursor == first
        assert (tmp_path / "cursor").read_text() == str(first)

        second = _insert(owner_engine, "login_failed")
        restarted = Shipper(siem_connect, Collector(), tmp_path / "cursor")
        try:
            restarted.tick()
            assert [r["id"] for r in restarted._send.of("bitacora")] == [second]
        finally:
            restarted.close()

    def test_collector_down_does_not_advance_the_cursor(self, shipper, owner_engine):
        before = shipper.cursor
        event_id = _insert(owner_engine, "login_failed")
        shipper.collector.fail = True
        with pytest.raises(OSError):
            shipper.tick()
        assert shipper.cursor == before

        shipper.collector.fail = False
        shipper.tick()
        assert event_id in [r["id"] for r in shipper.collector.of("bitacora")]

    def test_large_backlog_is_shipped_in_batches(self, shipper, owner_engine, monkeypatch):
        monkeypatch.setattr("app.siem_shipper.BATCH", 3)
        ids = [_insert(owner_engine, "login_failed") for _ in range(7)]
        assert shipper.tick() == 7
        assert [r["id"] for r in shipper.collector.of("bitacora")] == ids

    def test_corrupt_cursor_file_starts_from_zero(self, siem_connect, tmp_path):
        (tmp_path / "cursor").write_text("no-es-un-numero")
        assert Shipper(siem_connect, Collector(), tmp_path / "cursor").cursor == 0

    def test_heartbeat_is_emitted(self, shipper):
        shipper.tick()
        beat = shipper.collector.of("siem", "heartbeat")
        assert beat and beat[-1]["detail"]["cursor"] == shipper.cursor


class TestIntegrity:
    def test_healthy_log_has_no_problems(self, shipper, owner_engine):
        _insert(owner_engine, "login_failed")
        shipper.tick()
        assert shipper.integrity_problems() == []
        assert not shipper.collector.of("siem", "integrity_alert")

    def test_disabled_triggers_raise_an_integrity_alert(self, shipper, triggers_off):
        shipper.tick()
        alerts = shipper.collector.of("siem", "integrity_alert")
        assert alerts and alerts[0]["detail"]["reason"] == "triggers_disabled"
        assert set(alerts[0]["detail"]["triggers"]) == {"security_events_no_update_delete",
                                                        "security_events_no_truncate"}

    def test_deleted_and_modified_events_are_detected(self, shipper, owner_engine, triggers_off):
        gone, changed, intact = (_insert(owner_engine, "login_failed") for _ in range(3))
        shipper.tick()
        with owner_engine.begin() as conn:  # el "atacante" borra y edita la evidencia
            conn.execute(text("DELETE FROM kotaro.security_events WHERE id = :i"), {"i": gone})
            conn.execute(text("UPDATE kotaro.security_events SET ip = '10.0.0.1' WHERE id = :i"), {"i": changed})

        problems = {p["reason"]: p for p in shipper.integrity_problems()}
        assert problems["events_deleted"]["ids"] == [gone]
        assert problems["events_modified"]["ids"] == [changed]
        assert intact not in problems["events_deleted"]["ids"] + problems["events_modified"]["ids"]
        # Se avisa una sola vez por evento.
        again = {p["reason"] for p in shipper.integrity_problems()}
        assert not {"events_deleted", "events_modified"} & again

    def test_user_deletion_is_not_tampering(self, shipper, owner_engine, make_user):
        # El ON DELETE SET NULL de la FK cambia user_id: es legítimo.
        user = make_user()
        _insert(owner_engine, "login_failed", user_id=user.id)
        shipper.tick()
        with owner_engine.begin() as conn:
            conn.execute(text("DELETE FROM kotaro.users WHERE id = :i"), {"i": user.id})
        assert shipper.integrity_problems() == []

    def test_rewound_log_is_detected(self, shipper):
        shipper.cursor += 1_000_000
        assert [p["reason"] for p in shipper.integrity_problems()] == ["log_rewound"]


class TestLeastPrivilege:
    @pytest.mark.parametrize("sql", [
        "SELECT password_hash FROM kotaro.users",
        "SELECT email FROM kotaro.users",
        "SELECT * FROM kotaro.books",
        "SELECT * FROM kotaro.refresh_tokens",
        "INSERT INTO kotaro.security_events (event_type) VALUES ('login_failed')",
        "SELECT kotaro.purge_security_events()",
    ])
    def test_siem_role_cannot(self, siem_connect, sql):
        with siem_connect() as conn, pytest.raises(psycopg.Error):
            conn.execute(sql)

    def test_siem_role_sessions_are_read_only(self, siem_connect):
        with siem_connect() as conn:
            assert conn.execute("SHOW default_transaction_read_only").fetchone()[0] == "on"


def test_http_sender_rejects_non_http_urls():
    with pytest.raises(ValueError):
        http_sender("file:///etc/passwd")
