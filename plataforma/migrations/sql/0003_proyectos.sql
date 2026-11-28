-- =============================================================================
--  0003 · Proyecto, contrato, política, identidades y recursos (modelo 3.2–3.4)
-- =============================================================================
--  Aislamiento (modelo 5.1): cada tabla hija lleva project_id, UNIQUE
--  (project_id, id) y FK compuestas, para que una fila nunca apunte a otra de
--  otro proyecto (PostgreSQL revisa las FK sin RLS). La RLS va en 0004.

-- Proyectos ----------------------------------------------------------------------
CREATE TABLE platform.projects (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id            UUID NOT NULL REFERENCES platform.users(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    description         TEXT,
    base_url            TEXT NOT NULL,
    host                TEXT NOT NULL,
    is_lab              BOOLEAN NOT NULL DEFAULT false,
    verification_code   TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'pending',
    verification_method TEXT,
    verified_at         TIMESTAMPTZ,
    verified_host       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT projects_verification_code_uk UNIQUE (verification_code),
    CONSTRAINT projects_name_ck        CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    CONSTRAINT projects_description_ck CHECK (length(description) <= 500),
    CONSTRAINT projects_base_url_ck    CHECK (base_url ~ '^https?://' AND length(base_url) <= 2048),
    CONSTRAINT projects_host_ck        CHECK (host = lower(host) AND host ~ '^[a-z0-9.:\[\]-]{1,253}$'),
    CONSTRAINT projects_code_ck        CHECK (verification_code ~ '^[A-Za-z0-9_-]{32,64}$'),
    CONSTRAINT projects_status_ck      CHECK (verification_status IN ('pending', 'verified')),
    CONSTRAINT projects_method_ck      CHECK (verification_method IN ('file', 'dns', 'lab')),
    -- Verificado implica que el host verificado es exactamente el actual (modelo 4.1).
    CONSTRAINT projects_verified_ck    CHECK (verification_status <> 'verified'
                                              OR (verified_host = host AND verified_at IS NOT NULL
                                                  AND verification_method IS NOT NULL)),
    -- El método "lab" solo en proyectos de laboratorio, y un proyecto de
    -- laboratorio solo se verifica por ese método (ADR-016).
    CONSTRAINT projects_lab_ck         CHECK ((verification_method = 'lab') IS NOT TRUE OR is_lab),
    CONSTRAINT projects_lab_method_ck  CHECK (NOT is_lab OR verification_method IS NULL OR verification_method = 'lab')
);
CREATE INDEX projects_owner_idx ON platform.projects(owner_id);

-- Sin términos de uso aceptados no hay proyectos.
CREATE FUNCTION platform.tg_projects_require_terms()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM platform.users WHERE id = NEW.owner_id AND terms_accepted_at IS NOT NULL) THEN
        RAISE EXCEPTION 'Hay que aceptar los términos de uso antes de crear un proyecto' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER projects_require_terms BEFORE INSERT ON platform.projects
    FOR EACH ROW EXECUTE FUNCTION platform.tg_projects_require_terms();

-- Inmutables, updated_at, y cambiar de host pierde la verificación (modelo 4.1).
CREATE FUNCTION platform.tg_projects_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.owner_id <> OLD.owner_id OR NEW.is_lab <> OLD.is_lab
       OR NEW.created_at <> OLD.created_at OR NEW.verification_code <> OLD.verification_code THEN
        RAISE EXCEPTION 'id, owner_id, is_lab, verification_code y created_at son inmutables'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.host <> OLD.host THEN
        NEW.verification_status := 'pending';
        NEW.verification_method := NULL;
        NEW.verified_at := NULL;
        NEW.verified_host := NULL;
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
CREATE TRIGGER projects_before_update BEFORE UPDATE ON platform.projects
    FOR EACH ROW EXECUTE FUNCTION platform.tg_projects_before_update();

-- Versiones del contrato (inmutables) -----------------------------------------------
CREATE TABLE platform.contract_versions (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    number          INTEGER NOT NULL,
    document        BYTEA NOT NULL,
    source          TEXT NOT NULL,
    source_url      TEXT,
    format          TEXT NOT NULL,
    openapi_version TEXT NOT NULL,
    sha256          CHAR(64) NOT NULL,
    warnings        JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT cv_project_id_uk UNIQUE (project_id, id),
    CONSTRAINT cv_number_uk     UNIQUE (project_id, number),
    CONSTRAINT cv_document_ck   CHECK (octet_length(document) BETWEEN 1 AND 5 * 1024 * 1024),
    CONSTRAINT cv_source_ck     CHECK (source IN ('file', 'url') AND (source = 'url') = (source_url IS NOT NULL)),
    CONSTRAINT cv_format_ck     CHECK (format IN ('json', 'yaml')),
    CONSTRAINT cv_openapi_ck    CHECK (openapi_version ~ '^3\.[01]\.[0-9]+$'),
    CONSTRAINT cv_sha256_ck     CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT cv_warnings_ck   CHECK (jsonb_typeof(warnings) = 'array' AND pg_column_size(warnings) <= 65536)
);

-- Número consecutivo por proyecto (también para runs, en 0004).
CREATE FUNCTION platform.tg_next_number()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    -- Serializa a quienes numeran en el mismo proyecto y la misma tabla.
    PERFORM pg_advisory_xact_lock(hashtext(TG_TABLE_NAME), hashtext(NEW.project_id::text));
    EXECUTE format('SELECT coalesce(max(number), 0) + 1 FROM platform.%I WHERE project_id = $1', TG_TABLE_NAME)
       INTO NEW.number USING NEW.project_id;
    RETURN NEW;
END $$;
CREATE TRIGGER contract_versions_number BEFORE INSERT ON platform.contract_versions
    FOR EACH ROW EXECUTE FUNCTION platform.tg_next_number();

CREATE FUNCTION platform.tg_immutable()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '% es inmutable (% bloqueado)', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
-- Solo UPDATE: el borrado llega en cascada al borrar el proyecto.
CREATE TRIGGER contract_versions_immutable BEFORE UPDATE ON platform.contract_versions
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

-- Operaciones (estables a nivel proyecto) y su detalle por versión ---------------------
CREATE TABLE platform.operations (
    id                  UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id          UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    method              TEXT NOT NULL,
    normalized_path     TEXT NOT NULL,
    suggested_policy    TEXT,
    policy              TEXT,
    owner_field         TEXT,
    resource_parameters JSONB NOT NULL DEFAULT '[]'::jsonb,
    confirmed_at        TIMESTAMPTZ,
    modified_at         TIMESTAMPTZ,
    modified_by         UUID,
    retired_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT op_project_id_uk  UNIQUE (project_id, id),
    CONSTRAINT op_identity_uk    UNIQUE (project_id, method, normalized_path),
    CONSTRAINT op_method_ck      CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')),
    CONSTRAINT op_path_ck        CHECK (normalized_path ~ '^/' AND length(normalized_path) <= 2048),
    CONSTRAINT op_policy_ck      CHECK (policy IN ('public', 'authenticated', 'owner_only', 'owner_or_admin', 'admin_only')
                                        AND suggested_policy IN ('public', 'authenticated', 'owner_only', 'owner_or_admin', 'admin_only')),
    -- Una plantilla de propiedad exige el campo que identifica al dueño.
    CONSTRAINT op_owner_field_ck CHECK (policy NOT IN ('owner_only', 'owner_or_admin') OR owner_field IS NOT NULL),
    CONSTRAINT op_owner_len_ck   CHECK (length(owner_field) BETWEEN 1 AND 200),
    CONSTRAINT op_confirmed_ck   CHECK ((policy IS NULL) = (confirmed_at IS NULL)),
    CONSTRAINT op_resource_ck    CHECK (jsonb_typeof(resource_parameters) = 'array'),
    -- Diferida: al borrar una cuenta, la cascada llega aquí en el segundo nivel.
    CONSTRAINT op_modified_by_fk FOREIGN KEY (modified_by) REFERENCES platform.users(id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE platform.operation_versions (
    project_id           UUID NOT NULL,
    contract_version_id  UUID NOT NULL,
    operation_id         UUID NOT NULL,
    path                 TEXT NOT NULL,
    openapi_operation_id TEXT,
    parameters           JSONB NOT NULL DEFAULT '[]'::jsonb,
    security             JSONB,
    schemas              JSONB NOT NULL DEFAULT '{}'::jsonb,

    PRIMARY KEY (contract_version_id, operation_id),
    CONSTRAINT ov_cv_fk FOREIGN KEY (project_id, contract_version_id)
        REFERENCES platform.contract_versions(project_id, id) ON DELETE CASCADE,
    CONSTRAINT ov_op_fk FOREIGN KEY (project_id, operation_id)
        REFERENCES platform.operations(project_id, id) ON DELETE CASCADE,
    CONSTRAINT ov_path_ck CHECK (path ~ '^/' AND length(path) <= 2048)
);
CREATE TRIGGER operation_versions_immutable BEFORE UPDATE ON platform.operation_versions
    FOR EACH ROW EXECUTE FUNCTION platform.tg_immutable();

-- Identidades de prueba -------------------------------------------------------------------
CREATE TABLE platform.identities (
    id                    UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id            UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    role                  TEXT NOT NULL DEFAULT 'user',
    role_label            TEXT,
    auth_type             TEXT NOT NULL,
    encrypted_credential  BYTEA,
    key_version           SMALLINT,
    credential_suffix     TEXT,
    field_name            TEXT,
    login_operation_id    UUID,
    status                TEXT NOT NULL DEFAULT 'active',
    last_tested_at        TIMESTAMPTZ,
    last_test_status_code SMALLINT,
    deleted_at            TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT id_project_id_uk UNIQUE (project_id, id),
    CONSTRAINT id_login_op_fk   FOREIGN KEY (project_id, login_operation_id) REFERENCES platform.operations(project_id, id),
    CONSTRAINT id_name_ck       CHECK (length(btrim(name)) BETWEEN 1 AND 60),
    CONSTRAINT id_role_ck       CHECK (role IN ('admin', 'user', 'other')),
    CONSTRAINT id_role_label_ck CHECK (length(role_label) <= 60),
    CONSTRAINT id_auth_type_ck  CHECK (auth_type IN ('none', 'login', 'bearer', 'cookie', 'header')),
    CONSTRAINT id_status_ck     CHECK (status IN ('active', 'expired_credential')),
    -- Credencial presente si y solo si la identidad la necesita y no se borró.
    CONSTRAINT id_credential_ck CHECK ((encrypted_credential IS NULL) = (auth_type = 'none' OR deleted_at IS NOT NULL)),
    CONSTRAINT id_key_ck        CHECK ((encrypted_credential IS NULL) = (key_version IS NULL)
                                       AND (encrypted_credential IS NULL) = (credential_suffix IS NULL)
                                       AND octet_length(encrypted_credential) <= 8192
                                       AND length(credential_suffix) <= 4),
    CONSTRAINT id_field_ck      CHECK ((auth_type IN ('cookie', 'header')) = (field_name IS NOT NULL)
                                       AND field_name ~ '^[A-Za-z0-9!#$%&''*+.^_`|~-]{1,100}$'),
    CONSTRAINT id_login_ck      CHECK ((auth_type = 'login') = (login_operation_id IS NOT NULL)),
    -- La anónima no se borra.
    CONSTRAINT id_anon_ck       CHECK (auth_type <> 'none' OR deleted_at IS NULL)
);
CREATE UNIQUE INDEX id_one_anonymous_uk ON platform.identities(project_id) WHERE auth_type = 'none';
CREATE UNIQUE INDEX id_name_uk ON platform.identities(project_id, name) WHERE deleted_at IS NULL;

-- Cada proyecto nace con su identidad anónima (modelo 3.4).
CREATE FUNCTION platform.tg_projects_anonymous_identity()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    INSERT INTO platform.identities (project_id, name, role, auth_type) VALUES (NEW.id, 'Anónima', 'other', 'none');
    RETURN NULL;
END $$;
CREATE TRIGGER projects_anonymous_identity AFTER INSERT ON platform.projects
    FOR EACH ROW EXECUTE FUNCTION platform.tg_projects_anonymous_identity();

-- Recursos por identidad ---------------------------------------------------------------------
CREATE TABLE platform.resources (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    project_id    UUID NOT NULL REFERENCES platform.projects(id) ON DELETE CASCADE,
    identity_id   UUID NOT NULL,
    resource_type TEXT NOT NULL,
    value         TEXT NOT NULL,
    source        TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (id),
    CONSTRAINT rs_project_id_uk UNIQUE (project_id, id),
    -- Un objeto tiene un solo dueño.
    CONSTRAINT rs_value_uk      UNIQUE (project_id, resource_type, value),
    CONSTRAINT rs_identity_fk   FOREIGN KEY (project_id, identity_id)
        REFERENCES platform.identities(project_id, id) ON DELETE CASCADE,
    CONSTRAINT rs_type_ck       CHECK (resource_type ~ '^[a-z0-9_-]{1,60}$'),
    CONSTRAINT rs_value_ck      CHECK (length(value) BETWEEN 1 AND 200),
    CONSTRAINT rs_source_ck     CHECK (source IN ('discovered', 'manual'))
);

-- Permisos de la API (el worker, en 0004 junto con la RLS) -------------------------------------
GRANT SELECT, DELETE ON platform.projects TO platform_app;
GRANT INSERT (owner_id, name, description, base_url, host, is_lab, verification_code) ON platform.projects TO platform_app;
GRANT UPDATE (name, description, base_url, host, verification_status, verification_method, verified_at, verified_host)
    ON platform.projects TO platform_app;

GRANT SELECT ON platform.contract_versions TO platform_app;
GRANT INSERT (project_id, document, source, source_url, format, openapi_version, sha256, warnings)
    ON platform.contract_versions TO platform_app;

GRANT SELECT ON platform.operations TO platform_app;
GRANT INSERT (project_id, method, normalized_path, suggested_policy, resource_parameters) ON platform.operations TO platform_app;
GRANT UPDATE (suggested_policy, policy, owner_field, resource_parameters, confirmed_at, modified_at, modified_by, retired_at)
    ON platform.operations TO platform_app;

GRANT SELECT ON platform.operation_versions TO platform_app;
GRANT INSERT (project_id, contract_version_id, operation_id, path, openapi_operation_id, parameters, security, schemas)
    ON platform.operation_versions TO platform_app;

GRANT SELECT ON platform.identities TO platform_app;
GRANT INSERT (project_id, name, role, role_label, auth_type, encrypted_credential, key_version, credential_suffix,
              field_name, login_operation_id) ON platform.identities TO platform_app;
GRANT UPDATE (name, role, role_label, encrypted_credential, key_version, credential_suffix, field_name,
              login_operation_id, status, last_tested_at, last_test_status_code, deleted_at)
    ON platform.identities TO platform_app;

GRANT SELECT, DELETE ON platform.resources TO platform_app;
GRANT INSERT (project_id, identity_id, resource_type, value, source) ON platform.resources TO platform_app;
GRANT UPDATE (identity_id, resource_type, value) ON platform.resources TO platform_app;
