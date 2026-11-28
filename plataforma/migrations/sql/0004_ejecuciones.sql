-- =============================================================================
--  0004 · Ejecuciones, resultados, hallazgos, paquetes y métricas (modelo 3.5–3.6)
--         + Row-Level Security y permisos del worker para todo el proyecto
-- =============================================================================

-- Ejecuciones: también son la cola del motor (ADR-017) --------------------------------
CREATE TABLE platform.runs (
    id                  UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id          UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    number              INTEGER NOT NULL,
    contract_version_id UUID,
    source_run_id       UUID,
    created_by          UUID NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued',
    end_reason          TEXT,
    config              JSONB NOT NULL,
    claimed_by          TEXT,
    started_at          TIMESTAMPTZ,
    heartbeat_at        TIMESTAMPTZ,
    cancel_requested_at TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    requests_sent       INTEGER NOT NULL DEFAULT 0,
    current_module      TEXT,
    cells_planned       INTEGER NOT NULL DEFAULT 0,
    cells_evaluated     INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT runs_project_id_uk UNIQUE (project_id, id),
    CONSTRAINT runs_number_uk     UNIQUE (project_id, number),
    CONSTRAINT runs_cv_fk         FOREIGN KEY (project_id, contract_version_id) REFERENCES platform.contract_versions(project_id, id),
    CONSTRAINT runs_source_fk     FOREIGN KEY (project_id, source_run_id) REFERENCES platform.runs(project_id, id),
    CONSTRAINT runs_created_by_fk FOREIGN KEY (created_by) REFERENCES platform.users(id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT runs_status_ck     CHECK (status IN ('queued', 'running', 'completed', 'cancelled', 'failed')),
    -- end_reason nulo mientras está activa; coherente con el estado final (modelo 4.2).
    CONSTRAINT runs_end_reason_ck CHECK (
        (status IN ('queued', 'running') AND end_reason IS NULL AND finished_at IS NULL)
        OR (status = 'completed' AND end_reason IN ('normal', 'limit_reached'))
        OR (status = 'cancelled' AND end_reason IN ('cancelled_by_user', 'verification_invalid'))
        OR (status = 'failed'    AND end_reason IN ('worker_lost', 'lost_in_queue', 'error'))),
    CONSTRAINT runs_finished_ck   CHECK (status IN ('queued', 'running') OR finished_at IS NOT NULL),
    CONSTRAINT runs_running_ck    CHECK (status <> 'running' OR (started_at IS NOT NULL AND claimed_by IS NOT NULL)),
    CONSTRAINT runs_config_ck     CHECK (jsonb_typeof(config) = 'object' AND pg_column_size(config) <= 16384),
    CONSTRAINT runs_progress_ck   CHECK (requests_sent >= 0 AND cells_planned >= 0 AND cells_evaluated >= 0),
    CONSTRAINT runs_claimed_ck    CHECK (length(claimed_by) <= 100)
);
-- Una ejecución activa por proyecto: lo garantiza la BD, no la API.
CREATE UNIQUE INDEX runs_one_active_uk ON platform.runs(project_id) WHERE status IN ('queued', 'running');
-- La cola: el worker busca las queued más antiguas.
CREATE INDEX runs_queue_idx ON platform.runs(created_at) WHERE status = 'queued';
CREATE TRIGGER runs_number BEFORE INSERT ON platform.runs
    FOR EACH ROW EXECUTE FUNCTION platform.tg_next_number();

CREATE FUNCTION platform.tg_runs_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.project_id <> OLD.project_id OR NEW.number <> OLD.number
       OR NEW.config <> OLD.config OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at
       OR NEW.contract_version_id IS DISTINCT FROM OLD.contract_version_id
       OR NEW.source_run_id IS DISTINCT FROM OLD.source_run_id THEN
        RAISE EXCEPTION 'La configuración de una ejecución es inmutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
           (OLD.status = 'queued'  AND NEW.status IN ('running', 'cancelled', 'failed'))
        OR (OLD.status = 'running' AND NEW.status IN ('completed', 'cancelled', 'failed'))) THEN
        RAISE EXCEPTION 'Transición de ejecución no válida: % -> %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status IN ('completed', 'cancelled', 'failed') AND ROW(NEW.*) IS DISTINCT FROM ROW(OLD.*) THEN
        RAISE EXCEPTION 'Una ejecución terminada no se modifica' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER runs_before_update BEFORE UPDATE ON platform.runs
    FOR EACH ROW EXECUTE FUNCTION platform.tg_runs_before_update();

-- Resultados: la matriz y la cobertura (ADR-018) ---------------------------------------
CREATE TABLE platform.results (
    project_id   UUID NOT NULL,
    run_id       UUID NOT NULL,
    module       TEXT NOT NULL,
    operation_id UUID,
    identity_id  UUID NOT NULL,
    expected     TEXT,
    observed     TEXT,
    verdict      TEXT NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT res_cell_uk  UNIQUE NULLS NOT DISTINCT (run_id, module, operation_id, identity_id),
    CONSTRAINT res_run_fk   FOREIGN KEY (project_id, run_id) REFERENCES platform.runs(project_id, id) ON DELETE CASCADE,
    CONSTRAINT res_op_fk    FOREIGN KEY (project_id, operation_id) REFERENCES platform.operations(project_id, id),
    CONSTRAINT res_id_fk    FOREIGN KEY (project_id, identity_id) REFERENCES platform.identities(project_id, id),
    CONSTRAINT res_module_ck  CHECK (module IN ('authentication', 'configuration', 'object_access', 'function_access',
                                                'properties', 'resource_consumption', 'sql_injection', 'zap', 'nuclei')),
    CONSTRAINT res_verdict_ck CHECK (verdict IN ('pass', 'fail', 'skipped', 'error')),
    CONSTRAINT res_text_ck    CHECK (length(expected) <= 200 AND length(observed) <= 200)
);
CREATE TRIGGER results_immutable BEFORE UPDATE ON platform.results
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

-- Lo que el motor creó en la API del usuario y debe borrar ------------------------------
CREATE TABLE platform.created_resources (
    id           UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id   UUID NOT NULL,
    run_id       UUID NOT NULL,
    operation_id UUID NOT NULL,
    location     TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    attempts     SMALLINT NOT NULL DEFAULT 0,
    last_error   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at   TIMESTAMPTZ,

    PRIMARY KEY (id),
    CONSTRAINT cr_run_fk      FOREIGN KEY (project_id, run_id) REFERENCES platform.runs(project_id, id) ON DELETE CASCADE,
    CONSTRAINT cr_op_fk       FOREIGN KEY (project_id, operation_id) REFERENCES platform.operations(project_id, id),
    CONSTRAINT cr_location_ck CHECK (location ~ '^/' AND length(location) <= 2048),
    CONSTRAINT cr_status_ck   CHECK (status IN ('pending', 'deleted', 'failed') AND (status = 'deleted') = (deleted_at IS NOT NULL)),
    CONSTRAINT cr_attempts_ck CHECK (attempts BETWEEN 0 AND 3 AND (status <> 'failed' OR attempts = 3)),
    CONSTRAINT cr_error_ck    CHECK (length(last_error) <= 200)
);

-- Catálogo de tipos de hallazgo con su recomendación (R3) ---------------------------------
CREATE TABLE platform.finding_types (
    code               TEXT PRIMARY KEY,
    module             TEXT NOT NULL,
    owasp_category     TEXT NOT NULL,
    cwe                TEXT,
    default_severity   TEXT NOT NULL,
    title              TEXT NOT NULL,
    recommendation     TEXT NOT NULL,
    reference_links       JSONB NOT NULL DEFAULT '[]'::jsonb,
    gateway_mitigation TEXT,

    CONSTRAINT ft_code_ck     CHECK (code ~ '^[a-z_]+(\.[a-z0-9_]+){1,2}$' AND split_part(code, '.', 1) = module),
    CONSTRAINT ft_module_ck   CHECK (module IN ('authentication', 'configuration', 'object_access', 'function_access',
                                                'properties', 'resource_consumption', 'sql_injection', 'zap', 'nuclei')),
    CONSTRAINT ft_owasp_ck    CHECK (owasp_category ~ '^API([1-9]|10):2023$'),
    CONSTRAINT ft_cwe_ck      CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    CONSTRAINT ft_severity_ck CHECK (default_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT ft_text_ck     CHECK (length(title) BETWEEN 1 AND 120 AND length(recommendation) BETWEEN 20 AND 4000),
    CONSTRAINT ft_refs_ck     CHECK (jsonb_typeof(reference_links) = 'array'),
    CONSTRAINT ft_gateway_ck  CHECK (gateway_mitigation IN ('security_headers', 'hsts', 'cors_restrict', 'hide_server_info',
                                                            'generic_errors', 'rate_limit_route', 'rate_limit_global',
                                                            'body_size_limit', 'tls_only'))
);

-- Hallazgos, ocurrencias e historial (ADR-018) --------------------------------------------
CREATE TABLE platform.findings (
    id                UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id        UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    module            TEXT NOT NULL,
    finding_type      TEXT NOT NULL REFERENCES platform.finding_types(code),
    operation_id      UUID,
    identity_id       UUID NOT NULL,
    severity          TEXT NOT NULL,
    title             TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'new',
    dismissal_reason  TEXT,
    justification     TEXT,
    resolution_reason TEXT,
    first_run_id      UUID NOT NULL,
    last_run_id       UUID NOT NULL,
    detected_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at       TIMESTAMPTZ,
    metric_id         UUID,

    PRIMARY KEY (id),
    CONSTRAINT fd_project_id_uk UNIQUE (project_id, id),
    -- La huella: un hallazgo lógico por (módulo, tipo, operación, identidad).
    CONSTRAINT fd_fingerprint_uk UNIQUE NULLS NOT DISTINCT (project_id, module, finding_type, operation_id, identity_id),
    CONSTRAINT fd_op_fk     FOREIGN KEY (project_id, operation_id) REFERENCES platform.operations(project_id, id),
    CONSTRAINT fd_id_fk     FOREIGN KEY (project_id, identity_id) REFERENCES platform.identities(project_id, id),
    CONSTRAINT fd_first_fk  FOREIGN KEY (project_id, first_run_id) REFERENCES platform.runs(project_id, id),
    CONSTRAINT fd_last_fk   FOREIGN KEY (project_id, last_run_id) REFERENCES platform.runs(project_id, id),
    CONSTRAINT fd_module_ck CHECK (split_part(finding_type, '.', 1) = module),
    CONSTRAINT fd_severity_ck CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT fd_title_ck  CHECK (length(title) BETWEEN 1 AND 200),
    CONSTRAINT fd_status_ck CHECK (status IN ('new', 'persistent', 'regression', 'resolved', 'accepted')),
    -- Aceptar exige motivo y justificación; resuelto exige motivo (modelo 3.5).
    CONSTRAINT fd_accepted_ck CHECK ((status = 'accepted') = (dismissal_reason IS NOT NULL)
                                     AND (dismissal_reason IS NULL) = (justification IS NULL)
                                     AND dismissal_reason IN ('accepted_risk', 'false_positive')
                                     AND length(btrim(justification)) BETWEEN 10 AND 1000),
    CONSTRAINT fd_resolved_ck CHECK ((status = 'resolved') = (resolution_reason IS NOT NULL)
                                     AND (status = 'resolved') = (resolved_at IS NOT NULL)
                                     AND resolution_reason IN ('not_detected', 'identity_deleted', 'operation_retired'))
);
CREATE INDEX fd_open_idx ON platform.findings(project_id) WHERE status IN ('new', 'persistent', 'regression');

-- Transiciones válidas de un hallazgo (modelo 4.3).
CREATE FUNCTION platform.tg_findings_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.project_id <> OLD.project_id OR NEW.module <> OLD.module
       OR NEW.finding_type <> OLD.finding_type OR NEW.operation_id IS DISTINCT FROM OLD.operation_id
       OR NEW.identity_id <> OLD.identity_id OR NEW.first_run_id <> OLD.first_run_id
       OR NEW.detected_at <> OLD.detected_at THEN
        RAISE EXCEPTION 'La huella de un hallazgo es inmutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
           (OLD.status IN ('new', 'persistent', 'regression') AND NEW.status IN ('persistent', 'resolved', 'accepted'))
        OR (OLD.status = 'resolved' AND NEW.status = 'regression')
        OR (OLD.status = 'accepted' AND NEW.status = 'persistent')) THEN
        RAISE EXCEPTION 'Transición de hallazgo no válida: % -> %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER findings_before_update BEFORE UPDATE ON platform.findings
    FOR EACH ROW EXECUTE FUNCTION platform.tg_findings_before_update();

CREATE TABLE platform.finding_occurrences (
    project_id  UUID NOT NULL,
    finding_id  UUID NOT NULL,
    run_id      UUID NOT NULL,
    severity    TEXT NOT NULL,
    explanation TEXT,
    evidence    JSONB NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (finding_id, run_id),
    CONSTRAINT fo_finding_fk FOREIGN KEY (project_id, finding_id) REFERENCES platform.findings(project_id, id) ON DELETE CASCADE,
    CONSTRAINT fo_run_fk     FOREIGN KEY (project_id, run_id) REFERENCES platform.runs(project_id, id) ON DELETE CASCADE,
    CONSTRAINT fo_severity_ck CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT fo_explanation_ck CHECK (length(explanation) <= 2000),
    -- La evidencia llega ya enmascarada y truncada (cuerpos ≤ 10 KB).
    CONSTRAINT fo_evidence_ck CHECK (jsonb_typeof(evidence) = 'object' AND pg_column_size(evidence) <= 24576)
);
CREATE TRIGGER finding_occurrences_immutable BEFORE UPDATE ON platform.finding_occurrences
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

CREATE TABLE platform.finding_events (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    UUID NOT NULL,
    finding_id    UUID NOT NULL,
    from_status   TEXT,
    to_status     TEXT NOT NULL,
    reason        TEXT NOT NULL,
    run_id        UUID,
    user_id       UUID,
    justification TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT fe_finding_fk FOREIGN KEY (project_id, finding_id) REFERENCES platform.findings(project_id, id) ON DELETE CASCADE,
    CONSTRAINT fe_run_fk     FOREIGN KEY (project_id, run_id) REFERENCES platform.runs(project_id, id) ON DELETE CASCADE,
    CONSTRAINT fe_user_fk    FOREIGN KEY (user_id) REFERENCES platform.users(id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT fe_status_ck  CHECK (to_status IN ('new', 'persistent', 'regression', 'resolved', 'accepted')
                                    AND from_status IN ('new', 'persistent', 'regression', 'resolved', 'accepted')),
    CONSTRAINT fe_reason_ck  CHECK (reason IN ('detected', 'not_detected', 'regression', 'accepted', 'false_positive',
                                               'reverted', 'identity_deleted', 'operation_retired')),
    -- La causa es una ejecución (automático) o una persona (aceptar, revertir), nunca las dos.
    CONSTRAINT fe_cause_ck   CHECK ((run_id IS NULL) <> (user_id IS NULL)
                                    OR reason IN ('identity_deleted', 'operation_retired')),
    CONSTRAINT fe_just_ck    CHECK (length(justification) <= 1000)
);
-- El historial no se reescribe: solo inserción (el borrado llega en cascada con el proyecto).
CREATE TRIGGER finding_events_immutable BEFORE UPDATE ON platform.finding_events
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

-- Paquetes de protección (ADR-019, R4: se guarda la receta, no el .zip) ----------------------
CREATE TABLE platform.protection_packages (
    id          UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id  UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    run_id      UUID NOT NULL,
    finding_ids UUID[] NOT NULL DEFAULT '{}',
    mitigations TEXT[] NOT NULL DEFAULT '{}',
    template_version TEXT NOT NULL,
    sha256      CHAR(64) NOT NULL,
    created_by  UUID NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT pp_run_fk     FOREIGN KEY (project_id, run_id) REFERENCES platform.runs(project_id, id) ON DELETE CASCADE,
    CONSTRAINT pp_user_fk    FOREIGN KEY (created_by) REFERENCES platform.users(id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT pp_sha256_ck  CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT pp_sizes_ck   CHECK (cardinality(finding_ids) <= 1000 AND cardinality(mitigations) <= 50
                                    AND length(template_version) <= 20)
);
CREATE TRIGGER protection_packages_immutable BEFORE UPDATE ON platform.protection_packages
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

-- Solo de una ejecución completada.
CREATE FUNCTION platform.tg_packages_require_completed_run()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM platform.runs WHERE id = NEW.run_id AND status = 'completed') THEN
        RAISE EXCEPTION 'El paquete de protección sale de una ejecución completada' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER protection_packages_completed_run BEFORE INSERT ON platform.protection_packages
    FOR EACH ROW EXECUTE FUNCTION platform.tg_packages_require_completed_run();

-- Métricas anónimas (sin usuario, proyecto ni host) ------------------------------------------
CREATE TABLE platform.finding_metrics (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    week            DATE NOT NULL,
    module          TEXT NOT NULL,
    owasp_category  TEXT NOT NULL,
    cwe             TEXT,
    severity        TEXT NOT NULL,
    days_to_resolve INTEGER,
    regressions     INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT fm_week_ck  CHECK (extract(isodow FROM week) = 1),
    CONSTRAINT fm_days_ck  CHECK (days_to_resolve >= 0 AND regressions >= 0)
);
ALTER TABLE platform.findings ADD CONSTRAINT fd_metric_fk
    FOREIGN KEY (metric_id) REFERENCES platform.finding_metrics(id) ON DELETE SET NULL;

CREATE TABLE platform.daily_metrics (
    date   DATE NOT NULL,
    metric TEXT NOT NULL,
    value  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (date, metric),
    CONSTRAINT dm_metric_ck CHECK (metric IN ('new_users', 'deleted_accounts', 'projects_created', 'runs_started',
                                              'runs_cancelled', 'runs_failed')),
    CONSTRAINT dm_value_ck  CHECK (value >= 0)
);

-- =============================================================================
--  Row-Level Security (modelo 5.1)
-- =============================================================================
-- platform_app: solo lo del usuario de la petición (app.user_id). Sin la
-- variable no ve nada (falla cerrado). USING = WITH CHECK: tampoco escribe en
-- un proyecto ajeno. El admin no es dueño de nada: no ve contenido.
-- platform_worker: procesa ejecuciones de todos; lo limitan sus privilegios y
-- las FK compuestas. Las tablas son de platform_owner (sin FORCE).
ALTER TABLE platform.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY projects_owner ON platform.projects TO platform_app
    USING (owner_id = platform.current_app_user_id())
    WITH CHECK (owner_id = platform.current_app_user_id());
CREATE POLICY projects_worker ON platform.projects TO platform_worker USING (true) WITH CHECK (true);

DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['contract_versions', 'operations', 'operation_versions', 'identities', 'resources',
                             'runs', 'results', 'created_resources', 'findings', 'finding_occurrences',
                             'finding_events', 'protection_packages'] LOOP
        EXECUTE format('ALTER TABLE platform.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY %I ON platform.%I TO platform_app '
                       'USING (EXISTS (SELECT 1 FROM platform.projects p WHERE p.id = project_id)) '
                       'WITH CHECK (EXISTS (SELECT 1 FROM platform.projects p WHERE p.id = project_id))',
                       t || '_owner', t);
        EXECUTE format('CREATE POLICY %I ON platform.%I TO platform_worker USING (true) WITH CHECK (true)',
                       t || '_worker', t);
    END LOOP;
END $$;

-- =============================================================================
--  Permisos
-- =============================================================================
-- API ---------------------------------------------------------------------------------------
GRANT SELECT ON platform.runs TO platform_app;
GRANT INSERT (project_id, contract_version_id, source_run_id, created_by, config) ON platform.runs TO platform_app;
-- Cancelar: en cola la API la cierra; en curso solo lo pide (el worker la detiene).
GRANT UPDATE (cancel_requested_at, status, end_reason, finished_at) ON platform.runs TO platform_app;
GRANT SELECT ON platform.results, platform.created_resources, platform.finding_occurrences TO platform_app;
GRANT SELECT ON platform.findings TO platform_app;
-- Aceptar / revertir un riesgo y los cierres administrativos (identidad borrada, operación retirada).
GRANT UPDATE (status, dismissal_reason, justification, resolution_reason, resolved_at) ON platform.findings TO platform_app;
GRANT SELECT ON platform.finding_events TO platform_app;
GRANT INSERT (project_id, finding_id, from_status, to_status, reason, run_id, user_id, justification)
    ON platform.finding_events TO platform_app;
GRANT SELECT ON platform.protection_packages TO platform_app;
GRANT INSERT (project_id, run_id, finding_ids, mitigations, template_version, sha256, created_by)
    ON platform.protection_packages TO platform_app;
GRANT SELECT ON platform.finding_types TO platform_app, platform_worker;
GRANT SELECT, INSERT, UPDATE ON platform.finding_metrics, platform.daily_metrics TO platform_app, platform_worker;

-- Worker ------------------------------------------------------------------------------------
-- Sin acceso a users ni a refresh_tokens; sin crear ejecuciones; sin DELETE.
GRANT SELECT ON platform.projects, platform.contract_versions, platform.operations, platform.operation_versions,
                platform.identities, platform.resources TO platform_worker;
GRANT UPDATE (verification_status, verification_method, verified_at, verified_host) ON platform.projects TO platform_worker;
GRANT UPDATE (status, last_tested_at, last_test_status_code) ON platform.identities TO platform_worker;
GRANT SELECT ON platform.runs TO platform_worker;
GRANT UPDATE (status, end_reason, claimed_by, started_at, heartbeat_at, finished_at, requests_sent,
              current_module, cells_planned, cells_evaluated) ON platform.runs TO platform_worker;
GRANT SELECT, INSERT ON platform.results, platform.finding_occurrences TO platform_worker;
GRANT SELECT ON platform.finding_events TO platform_worker;
GRANT INSERT (project_id, finding_id, from_status, to_status, reason, run_id, justification)
    ON platform.finding_events TO platform_worker;
GRANT SELECT, INSERT ON platform.created_resources TO platform_worker;
GRANT UPDATE (status, attempts, last_error, deleted_at) ON platform.created_resources TO platform_worker;
GRANT SELECT, INSERT ON platform.findings TO platform_worker;
GRANT UPDATE (severity, title, status, resolution_reason, resolved_at, last_run_id, metric_id)
    ON platform.findings TO platform_worker;
