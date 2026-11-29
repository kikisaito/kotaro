"""Ejecución de una corrida del motor (fase 6; ADR-017; hindama RF-44 a RF-53).

El worker llama a Runner.execute(run_id). Todo lo que un módulo no debe
poder saltarse vive aquí, en RunContext:

- Límites (RF-47): peticiones por segundo (5 por defecto, máximo 20), total
  (≤ 5 000) y duración (≤ 30 min). Al alcanzar uno, la ejecución termina
  como completed / limit_reached.
- Cancelación (RF-52): se comprueba antes de cada petición; la ejecución se
  detiene en menos de un segundo desde la siguiente petición.
- Latido: heartbeat_at y el progreso cada pocos segundos; si el worker muere,
  la reconciliación lo detecta (worker.py).
- Re-verificación de la propiedad antes de empezar (RF-20): si el código ya
  no está publicado, se cancela y el proyecto vuelve a pending.
- Identidades: login automático y renovación del token ante un 401 (RF-30,
  como mucho uno cada 30 s); si el login falla, la identidad queda
  expired_credential y sus celdas se omiten (RF-33). Un 401 que persiste con
  un login recién hecho es la respuesta de la API, no una credencial vencida.
- Recursos creados (RN-06): se anotan ANTES de crearlos y se borran al final.
- Toda petición sale por safe_http hacia el host verificado.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

import psycopg
from psycopg.rows import dict_row

from .. import verification as verif
from ..security.events import host_hmac
from ..security.safe_http import BlockedDestination, FetchError, InternalClient, Response, SafeClient
from . import findings
from .auth import AuthError, LoginOperation, Session, open_session, unseal
from .settings import EngineSettings

log = logging.getLogger("kotaro.engine")

DEFAULT_RPS = 5.0
HEARTBEAT_SECONDS = 5.0
CANCEL_CHECK_SECONDS = 0.5
RELOGIN_SECONDS = 30.0
TRANSIENT_LOGIN_STATUSES = {429, 502, 503, 504}           # el login responde, pero frena o no está disponible
TRANSIENT_LOGIN_REASONS = {"timeout", "connection_error", "dns_error", "tls_error"}   # como mucho un re-login cada 30 s por identidad


class RunStop(Exception):
    """La ejecución se detiene: (status, end_reason)."""

    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


class IdentityExpired(Exception):
    """La credencial de la identidad ya no sirve: se omiten sus celdas."""


@dataclass(frozen=True)
class Limits:
    rps: float = DEFAULT_RPS
    max_requests: int = 1000
    max_seconds: int = 15 * 60

    @classmethod
    def of(cls, config: dict) -> "Limits":
        raw = config.get("limits") or {}
        return cls(float(raw.get("rps", DEFAULT_RPS)), int(raw.get("max_requests", 1000)),
                   int(raw.get("max_minutes", 15)) * 60)


@dataclass
class Identity:
    id: uuid.UUID
    name: str
    role: str
    auth_type: str
    field_name: str | None
    login: LoginOperation | None
    credential: dict
    anonymous: bool = False
    session: Session | None = None
    expired: bool = False
    renewed_at: float = float("-inf")


@dataclass
class OperationInfo:
    id: uuid.UUID
    method: str
    path: str
    normalized_path: str
    policy: str
    owner_field: str | None
    resource_parameters: list
    parameters: list
    security: Any
    schemas: dict


@dataclass
class Cell:
    module: str
    operation: OperationInfo | None
    identity: Identity
    data: dict = field(default_factory=dict)

    @property
    def variant(self) -> str:
        """Distingue varias comprobaciones de un módulo sobre la misma operación e identidad."""
        d = self.data
        return str(d.get("variant") or d.get("check") or d.get("param") or "")[:100]


@dataclass
class CellResult:
    verdict: str                      # pass / fail / skipped / error
    expected: str | None = None
    observed: str | None = None
    detections: list[dict] = field(default_factory=list)  # {"finding_type", "severity", "title", "evidence"}


class Module:
    """Un módulo de prueba. `plan` dice qué celdas evaluará; `evaluate`, cómo."""

    name: str = ""
    risky: bool = False               # riesgo medio/alto: exige confirmación (RF-46)
    runs_last: bool = False           # carga la API (límites, bloqueos): va después de los demás módulos

    def requirements(self, ctx: "RunContext") -> str | None:
        """Motivo por el que no se puede ejecutar (RF-45), o None."""
        return None

    def plan(self, ctx: "RunContext") -> Iterable[Cell]:
        raise NotImplementedError

    def evaluate(self, ctx: "RunContext", cell: Cell) -> CellResult:
        raise NotImplementedError


# --- Contexto de una ejecución ---------------------------------------------------------------

class RunContext:
    def __init__(self, conn: psycopg.Connection, settings: EngineSettings, run: dict, project: dict,
                 client: SafeClient, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.conn, self.settings, self.run, self.project, self.client = conn, settings, run, project, client
        self.limits = Limits.of(run["config"])
        self._clock, self._sleep = clock, sleep
        self._started = clock()
        self._next_slot = self._started
        self._last_cancel_check = float("-inf")
        self._last_heartbeat = self._started
        self.requests_sent = 0
        self.cells_evaluated = 0
        self.operations: list[OperationInfo] = []
        self.identities: list[Identity] = []
        self.resources: list[dict] = []
        self.created: dict[uuid.UUID, Identity] = {}
        self.detections: list[dict] = []
        self.internal = InternalClient(settings.internal_services)
        self._throttle_lock = threading.Lock()

    # Base de datos ---------------------------------------------------------------------------
    def execute(self, sql: str, params: dict | None = None):
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params or {})
            rows = cur.fetchall() if cur.description else []
        self.conn.commit()
        return rows

    def event(self, event_type: str, **detail) -> None:
        self.execute(
            "INSERT INTO platform.security_events (event_type, project_id, host_hmac, detail) "
            "VALUES (%(t)s, %(p)s, %(h)s, %(d)s::jsonb)",
            {"t": event_type, "p": self.project["id"], "h": host_hmac(self.project["host"], self.settings.audit_hmac_key),
             "d": json.dumps(detail, default=str)})

    # Control ----------------------------------------------------------------------------------
    def checkpoint(self) -> None:
        """Cancelación, duración y latido. Se llama antes de cada petición y entre celdas."""
        now = self._clock()
        if now - self._started > self.limits.max_seconds:
            raise RunStop("completed", "limit_reached")
        if now - self._last_cancel_check >= CANCEL_CHECK_SECONDS:
            self._last_cancel_check = now
            rows = self.execute("SELECT cancel_requested_at FROM platform.runs WHERE id = %(r)s", {"r": self.run["id"]})
            if rows and rows[0]["cancel_requested_at"] is not None:
                raise RunStop("cancelled", "cancelled_by_user")
        if now - self._last_heartbeat >= HEARTBEAT_SECONDS:
            self.heartbeat()

    def heartbeat(self, current_module: str | None = None) -> None:
        self._last_heartbeat = self._clock()
        self.execute(
            "UPDATE platform.runs SET heartbeat_at = now(), requests_sent = %(q)s, cells_evaluated = %(c)s, "
            "current_module = coalesce(%(m)s, current_module) WHERE id = %(r)s",
            {"q": self.requests_sent, "c": self.cells_evaluated, "m": current_module, "r": self.run["id"]})

    def _throttle(self) -> None:
        with self._throttle_lock:
            if self.requests_sent >= self.limits.max_requests:
                raise RunStop("completed", "limit_reached")
            now = self._clock()
            wait = self._next_slot - now
            self._next_slot = max(self._next_slot, now) + 1.0 / self.limits.rps
        if wait > 0:
            self._sleep(wait)

    # Peticiones -------------------------------------------------------------------------------
    def url(self, path: str) -> str:
        return self.project["base_url"].rstrip("/") + path

    @property
    def risk_confirmed(self) -> bool:
        return bool(self.run["config"].get("confirmed_risk"))

    def anonymous(self) -> "Identity":
        return next(i for i in self.identities if i.anonymous)

    def raw_request(self, method: str, path: str, *, headers: dict | None = None, body: bytes | None = None,
                    max_bytes: int = 64 * 1024) -> Response:
        """Petición sin identidad (para probar credenciales vacías o alteradas). Con límites y cancelación."""
        return self._send(method, path, Session(), headers, body, max_bytes, False)

    def session_headers(self, identity: "Identity") -> dict:
        return dict(self._session(identity).headers)

    def _session(self, identity: Identity, renew: bool = False) -> Session:
        if identity.expired:
            raise IdentityExpired(identity.name)
        if identity.session is None or renew:
            self.checkpoint()
            self._throttle()
            if identity.auth_type == "login":
                self.requests_sent += 1  # el login también cuenta
            try:
                identity.session = open_session(identity.auth_type, identity.credential, identity.field_name,
                                                self.client, identity.login)
            except AuthError as exc:
                if exc.status in TRANSIENT_LOGIN_STATUSES or exc.status is None and exc.reason in TRANSIENT_LOGIN_REASONS:
                    # La API frena el login (su límite, a veces por nuestras propias pruebas) o no
                    # responde: la credencial no está vencida. Se omite en ESTA ejecución, sin marcarla.
                    identity.expired = True
                    log.warning("identity_unavailable", extra={"run_id": str(self.run["id"]), "reason": exc.reason,
                                                               "status": exc.status})
                else:
                    self._expire(identity, exc.reason)
                raise IdentityExpired(identity.name) from None
        return identity.session

    def _expire(self, identity: Identity, reason: str) -> None:
        identity.expired = True
        self.execute("UPDATE platform.identities SET status = 'expired_credential' WHERE id = %(i)s",
                     {"i": identity.id})
        log.warning("identity_expired", extra={"run_id": str(self.run["id"]), "reason": reason})

    def request(self, method: str, path: str, identity: Identity, *, headers: dict | None = None,
                body: bytes | None = None, max_bytes: int = 64 * 1024, follow_redirects: bool = False) -> Response:
        session = self._session(identity)
        response = self._send(method, path, session, headers, body, max_bytes, follow_redirects)
        if response.status == 401 and identity.auth_type == "login" and not identity.anonymous \
                and self._clock() - identity.renewed_at >= RELOGIN_SECONDS:
            # El token pudo vencer a mitad de la ejecución: un re-login (RF-30). Si el login falla, la
            # identidad vence (en _session). Si funciona y la operación sigue en 401, la credencial es
            # válida y el 401 es la respuesta de la API (falta de permiso): se devuelve tal cual.
            identity.renewed_at = self._clock()
            session = self._session(identity, renew=True)
            response = self._send(method, path, session, headers, body, max_bytes, follow_redirects)
        return response

    def burst(self, method: str, path: str, count: int, *, headers: dict | None = None, workers: int = 4) -> list[Response]:
        """`count` peticiones sin identidad en paralelo, al ritmo de la ejecución (rps) y no más.

        En serie, la latencia (un TLS por petición) deja el ritmo real muy por debajo del permitido
        y un límite de 10 r/s nunca se vería. La cancelación se comprueba antes de empezar y la
        ráfaga dura como mucho count / rps segundos.
        """
        self.checkpoint()

        def one(_):
            self._throttle()
            with self._throttle_lock:
                self.requests_sent += 1
            return self.client.request(method, self.url(path), headers=Session().apply(headers), max_bytes=16 * 1024,
                                       follow_redirects=False)

        with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as pool:
            responses = list(pool.map(one, range(count)))
        self.checkpoint()
        return responses

    def _send(self, method, path, session, headers, body, max_bytes, follow_redirects) -> Response:
        self.checkpoint()
        self._throttle()
        with self._throttle_lock:
            self.requests_sent += 1
        return self.client.request(method, self.url(path), headers=session.apply(headers), body=body,
                                   max_bytes=max_bytes, follow_redirects=follow_redirects)

    # Escáneres externos (fase 8) ---------------------------------------------------------------
    def wait(self, seconds: float) -> None:
        """Espera de un escáner, con cancelación, duración y latido (lo mismo que antes de cada petición)."""
        self.checkpoint()
        self._sleep(seconds)
        self.checkpoint()

    def remaining(self) -> tuple[int, int]:
        """(segundos, peticiones) que le quedan a la ejecución: el presupuesto de un escáner."""
        seconds = int(self.limits.max_seconds - (self._clock() - self._started))
        return max(0, seconds), max(0, self.limits.max_requests - self.requests_sent)

    def open_grant(self, scanner: str) -> dict:
        """Permiso del proxy de salida para el host verificado, con lo que le queda a la ejecución."""
        self.checkpoint()
        seconds, requests = self.remaining()
        if seconds < 10 or requests < 1:
            raise RunStop("completed", "limit_reached")
        body = json.dumps({"base_url": self.project["base_url"], "seconds": min(seconds + 60, 35 * 60),
                           "rps": self.limits.rps, "max_connections": requests}).encode()
        r = self.internal.request("POST", f"http://{self.settings.proxy_control}/grants", body=body,
                                  headers={"Authorization": f"Bearer {self.settings.proxy_control_token}",
                                           "Content-Type": "application/json"})
        if r.status != 201:
            raise FetchError(f"proxy_grant_{r.status}")
        grant = json.loads(r.body)
        log.info("scanner_grant_opened", extra={"run_id": str(self.run["id"]), "scanner": scanner, "grant": grant["id"]})
        return grant

    def close_grant(self, grant: dict, scanner: str) -> dict:
        """Revoca el permiso, suma sus conexiones al total y pasa a la bitácora lo que el proxy bloqueó."""
        try:
            r = self.internal.request("DELETE", f"http://{self.settings.proxy_control}/grants/{grant['id']}",
                                      headers={"Authorization": f"Bearer {self.settings.proxy_control_token}"})
            summary = json.loads(r.body) if r.status == 200 else {}
        except FetchError:
            summary = {}
        self.requests_sent += int(summary.get("connections", 0))
        for blocked in summary.get("blocked", [])[:20]:
            destination = str(blocked.get("destination") or "")
            host = destination.split("://", 1)[-1].rsplit(":", 1)[0]
            self.event("destination_blocked", reason=blocked.get("reason"), during="scanner", scanner=scanner,
                       run=self.run["number"], destination_hmac=host_hmac(host, self.settings.audit_hmac_key).hex()[:32])
        return summary

    # Resultados y recursos creados ------------------------------------------------------------
    def record(self, cell: Cell, result: CellResult) -> None:
        """La fila de results y los hallazgos de la celda, en UNA transacción (ADR-018, modelo 6.1)."""
        with self.conn.transaction(), findings.cursor(self.conn) as cur:
            cur.execute(
                "INSERT INTO platform.results (project_id, run_id, module, operation_id, identity_id, variant, "
                "expected, observed, verdict) VALUES (%(p)s, %(r)s, %(m)s, %(o)s, %(i)s, %(va)s, %(e)s, %(ob)s, %(v)s) "
                "ON CONFLICT DO NOTHING",
                {"p": self.project["id"], "r": self.run["id"], "m": cell.module, "va": cell.variant,
                 "o": cell.operation.id if cell.operation else None, "i": cell.identity.id,
                 "e": (result.expected or "")[:200] or None, "ob": (result.observed or "")[:200] or None,
                 "v": result.verdict})
            findings.record_detections(cur, self, cell, result)
        self.cells_evaluated += 1
        for d in result.detections:
            # Un escáner puede atribuir la detección a una operación concreta del contrato.
            self.detections.append({**d, "module": cell.module, "identity_id": cell.identity.id,
                                    "operation_id": d.get("operation_id") or (cell.operation.id if cell.operation else None)})

    def track_created(self, operation: OperationInfo, location: str, identity: Identity) -> uuid.UUID:
        """Anotar ANTES de crear (si el worker muere, queda constancia de qué borrar)."""
        rows = self.execute(
            "INSERT INTO platform.created_resources (project_id, run_id, operation_id, location) "
            "VALUES (%(p)s, %(r)s, %(o)s, %(l)s) RETURNING id",
            {"p": self.project["id"], "r": self.run["id"], "o": operation.id, "l": location[:2048]})
        self.created[rows[0]["id"]] = identity
        return rows[0]["id"]

    def cleanup(self) -> None:
        """Borra lo que la ejecución creó; tras 3 intentos queda failed y se informa."""
        pending = self.execute("SELECT id, location, attempts FROM platform.created_resources "
                               "WHERE run_id = %(r)s AND status = 'pending'", {"r": self.run["id"]})
        for row in pending:
            identity = self.created.get(row["id"])
            attempts, error = row["attempts"], None
            while attempts < 3:
                attempts += 1
                try:
                    if identity is None:
                        raise FetchError("identity_unavailable")
                    session = self._session(identity)
                    response = self.client.request("DELETE", self.url(row["location"]), headers=session.apply({}))
                    if response.status in (200, 202, 204, 404, 410):
                        error = None
                        break
                    error = f"HTTP {response.status}"
                except (FetchError, BlockedDestination, IdentityExpired) as exc:
                    error = getattr(exc, "reason", "error")
            if error is None:
                self.execute("UPDATE platform.created_resources SET status = 'deleted', deleted_at = now(), "
                             "attempts = %(a)s WHERE id = %(i)s", {"a": attempts, "i": row["id"]})
            else:
                self.execute("UPDATE platform.created_resources SET status = 'failed', attempts = 3, "
                             "last_error = %(e)s WHERE id = %(i)s", {"e": error[:200], "i": row["id"]})


# --- Ejecutor -------------------------------------------------------------------------------------

class Runner:
    def __init__(self, conn: psycopg.Connection, settings: EngineSettings, modules: dict[str, Module],
                 client_factory: Callable[..., SafeClient] = SafeClient,
                 txt_resolver=verif.dns_txt_resolver, clock=time.monotonic, sleep=time.sleep):
        self.conn, self.settings, self.modules = conn, settings, modules
        self._client_factory, self._txt, self._clock, self._sleep = client_factory, txt_resolver, clock, sleep

    def _one(self, sql, params):
        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
        self.conn.commit()
        return row

    def execute(self, run_id: uuid.UUID) -> RunContext:
        run = self._one("SELECT * FROM platform.runs WHERE id = %(r)s", {"r": run_id})
        project = self._one("SELECT * FROM platform.projects WHERE id = %(p)s", {"p": run["project_id"]})
        target = verif.target_for(project["host"], project["is_lab"], self.settings.lab_mode, self.settings.lab_targets)
        ctx = RunContext(self.conn, self.settings, run, project, None, self._clock, self._sleep)

        def blocked(exc: BlockedDestination) -> None:
            ctx.event("destination_blocked", reason=exc.reason, during="run", run=run["number"])

        ctx.client = self._client_factory(target, on_block=blocked)
        status, reason = "completed", "normal"
        try:
            self._reverify(ctx)
            self._load(ctx)
            modules = [self.modules[m] for m in run["config"].get("modules", []) if m in self.modules]
            # Los que cargan la API (y pueden agotar sus límites de login) van al final.
            modules.sort(key=lambda m: m.runs_last)
            plan: list[tuple[Module, list[Cell]]] = []
            for module in modules:
                problem = module.requirements(ctx)
                plan.append((module, [] if problem else list(module.plan(ctx))))
            ctx.execute("UPDATE platform.runs SET cells_planned = %(n)s WHERE id = %(r)s",
                        {"n": sum(len(c) for _, c in plan), "r": run["id"]})
            for module, cells in plan:
                ctx.heartbeat(module.name)
                for cell in cells:
                    ctx.checkpoint()
                    try:
                        result = module.evaluate(ctx, cell)
                    except IdentityExpired:
                        result = CellResult("skipped", observed="credencial vencida")
                    except (FetchError, BlockedDestination) as exc:
                        result = CellResult("error", observed=exc.reason)
                    except RunStop:
                        raise
                    except Exception as exc:  # noqa: BLE001 - una respuesta hostil no tumba la ejecución entera
                        log.exception("cell_failed", extra={"run_id": str(run_id), "module": module.name})
                        result = CellResult("error", observed=f"error interno del módulo ({type(exc).__name__})")
                    ctx.record(cell, result)
        except RunStop as stop:
            status, reason = stop.status, stop.reason
        except Exception:  # noqa: BLE001 - una ejecución fallida no tumba al worker
            log.exception("run_failed", extra={"run_id": str(run_id)})
            status, reason = "failed", "error"
        finally:
            try:
                ctx.cleanup()
            except Exception:  # noqa: BLE001
                log.exception("cleanup_failed", extra={"run_id": str(run_id)})
            self._finish(ctx, status, reason)
        return ctx

    def _reverify(self, ctx: RunContext) -> None:
        project = ctx.project
        if project["verification_status"] != "verified":
            raise RunStop("cancelled", "verification_invalid")
        method = project["verification_method"]
        if method == "lab":
            result = verif.check_lab(project["host"], project["is_lab"], self.settings.lab_mode, self.settings.lab_targets)
        elif method == "file":
            result = verif.check_file(project["base_url"], project["host"], project["verification_code"], ctx.client)
        else:
            result = verif.check_dns(project["host"], project["verification_code"], self._txt)
        if not result.ok:
            ctx.execute("UPDATE platform.projects SET verification_status = 'pending', verification_method = NULL, "
                        "verified_at = NULL, verified_host = NULL WHERE id = %(p)s", {"p": project["id"]})
            ctx.event("verification_lost", reason=result.reason, method=method, run=ctx.run["number"])
            raise RunStop("cancelled", "verification_invalid")

    def _load(self, ctx: RunContext) -> None:
        pid = ctx.project["id"]
        rows = ctx.execute(
            "SELECT DISTINCT ON (o.id) o.id, o.method, ov.path, o.normalized_path, o.policy, o.owner_field, "
            "o.resource_parameters, ov.parameters, ov.security, ov.schemas "
            "FROM platform.operations o JOIN platform.operation_versions ov ON ov.operation_id = o.id "
            "JOIN platform.contract_versions cv ON cv.id = ov.contract_version_id "
            "WHERE o.project_id = %(p)s AND o.retired_at IS NULL AND o.policy IS NOT NULL "
            "ORDER BY o.id, cv.number DESC", {"p": pid})
        ctx.operations = [OperationInfo(**r) for r in rows]
        paths = {r["id"]: (r["method"], r["path"]) for r in ctx.execute(
            "SELECT DISTINCT ON (o.id) o.id, o.method, ov.path FROM platform.operations o "
            "JOIN platform.operation_versions ov ON ov.operation_id = o.id "
            "JOIN platform.contract_versions cv ON cv.id = ov.contract_version_id "
            "WHERE o.project_id = %(p)s ORDER BY o.id, cv.number DESC", {"p": pid})}
        identities = []
        for r in ctx.execute("SELECT * FROM platform.identities WHERE project_id = %(p)s AND deleted_at IS NULL "
                             "AND status = 'active' ORDER BY created_at", {"p": pid}):
            credential = unseal(r["id"], bytes(r["encrypted_credential"]), key=self.settings.data_key) \
                if r["encrypted_credential"] is not None else {}
            login = None
            if r["login_operation_id"] in paths:
                method, path = paths[r["login_operation_id"]]
                login = LoginOperation(method, ctx.url(path))
            identities.append(Identity(r["id"], r["name"], r["role"], r["auth_type"], r["field_name"], login,
                                       credential, anonymous=r["auth_type"] == "none"))
        ctx.identities = identities
        ctx.resources = ctx.execute("SELECT resource_type, value, identity_id FROM platform.resources "
                                    "WHERE project_id = %(p)s ORDER BY resource_type, value", {"p": pid})

    def _finish(self, ctx: RunContext, status: str, reason: str) -> None:
        # Estado final y "resuelto por cobertura" en UNA transacción (modelo 6.2): vale también
        # para canceladas o fallidas, en lo que alcanzaron a evaluar.
        with ctx.conn.transaction(), findings.cursor(ctx.conn) as cur:
            cur.execute(
                "UPDATE platform.runs SET status = %(s)s, end_reason = %(e)s, finished_at = now(), heartbeat_at = now(), "
                "requests_sent = %(q)s, cells_evaluated = %(c)s, current_module = NULL "
                "WHERE id = %(r)s AND status = 'running'",
                {"s": status, "e": reason, "q": ctx.requests_sent, "c": ctx.cells_evaluated, "r": ctx.run["id"]})
            if cur.rowcount:
                ctx.resolved = findings.resolve_not_detected(cur, ctx.project["id"], ctx.run["id"])
        ctx.event("run_finished", run=ctx.run["number"], status=status, reason=reason,
                  requests=ctx.requests_sent, cells=ctx.cells_evaluated)
        metric = {"cancelled": "runs_cancelled", "failed": "runs_failed"}.get(status)
        if metric:
            ctx.execute("INSERT INTO platform.daily_metrics (date, metric, value) VALUES (current_date, %(m)s, 1) "
                        "ON CONFLICT (date, metric) DO UPDATE SET value = platform.daily_metrics.value + 1", {"m": metric})
