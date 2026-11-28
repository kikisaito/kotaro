-- =============================================================================
--  0002 · Cuentas, sesiones y bitácora (docs/plataforma/modelo-datos.md, 3.1 y 3.6)
-- =============================================================================
--  Mismas reglas que el laboratorio (hardened/db/01_init.sql y sus migraciones
--  0002, 0004 y 0005), adaptadas: roles analyst/admin, términos de uso, y una
--  bitácora sin FK que registra también las acciones de la plataforma.
--  Corre como platform_owner.

-- Usuarios ---------------------------------------------------------------------
CREATE TABLE platform.users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username             extensions.citext NOT NULL,
    email                extensions.citext NOT NULL,
    password_hash        TEXT NOT NULL,
    role                 TEXT NOT NULL DEFAULT 'analyst',
    failed_login_count   INTEGER NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    password_changed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sessions_valid_after TIMESTAMPTZ,
    totp_secret          BYTEA,
    totp_pending         BYTEA,
    mfa_enabled_at       TIMESTAMPTZ,
    totp_last_step       BIGINT NOT NULL DEFAULT 0,
    terms_accepted_at    TIMESTAMPTZ,
    terms_version        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT users_username_uk      UNIQUE (username),
    CONSTRAINT users_email_uk         UNIQUE (email),
    CONSTRAINT users_username_ck      CHECK (username ~ '^[a-zA-Z0-9_]{3,32}$'),
    CONSTRAINT users_email_ck         CHECK (length(email) <= 254 AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    CONSTRAINT users_password_hash_ck CHECK (password_hash LIKE '$argon2id$%' AND length(password_hash) BETWEEN 60 AND 255),
    CONSTRAINT users_role_ck          CHECK (role IN ('analyst', 'admin')),
    CONSTRAINT users_failed_login_ck  CHECK (failed_login_count >= 0),
    CONSTRAINT users_mfa_consistent_ck CHECK ((mfa_enabled_at IS NULL) = (totp_secret IS NULL)),
    CONSTRAINT users_totp_size_ck     CHECK (octet_length(totp_secret) <= 256 AND octet_length(totp_pending) <= 256),
    CONSTRAINT users_totp_step_ck     CHECK (totp_last_step >= 0),
    CONSTRAINT users_terms_ck         CHECK ((terms_accepted_at IS NULL) = (terms_version IS NULL)
                                             AND length(terms_version) <= 20)
);
COMMENT ON TABLE platform.users IS 'Usuarios de la plataforma (analyst / admin). Sin RLS: el login busca antes de saber quién es; se protege con privilegios por columna.';

-- Refresh tokens ----------------------------------------------------------------
CREATE TABLE platform.refresh_tokens (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES platform.users(id) ON DELETE CASCADE,
    family_id    UUID NOT NULL,
    token_hash   CHAR(64) NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    replaced_by  UUID REFERENCES platform.refresh_tokens(id),
    ip           INET,
    user_agent   VARCHAR(256),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT rt_token_hash_ck CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT rt_expires_ck    CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 days'),
    CONSTRAINT rt_replaced_ck   CHECK (replaced_by IS NULL OR used_at IS NOT NULL)
);
CREATE INDEX rt_user_idx   ON platform.refresh_tokens(user_id);
CREATE INDEX rt_family_idx ON platform.refresh_tokens(family_id);
CREATE UNIQUE INDEX rt_one_active_per_family_uk ON platform.refresh_tokens(family_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

-- Bitácora ----------------------------------------------------------------------
-- Sin FK a propósito: debe sobrevivir al borrado de cuentas y proyectos.
CREATE TABLE platform.security_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type  TEXT NOT NULL,
    user_id     UUID,
    project_id  UUID,
    ip          INET,
    path        VARCHAR(256),
    host_hmac   BYTEA,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT se_event_type_ck CHECK (event_type IN (
        -- cuentas (como el laboratorio)
        'login_success', 'login_failed', 'login_locked', 'access_denied', 'token_invalid',
        'token_reuse', 'tokens_revoked', 'rate_limited', 'password_changed', 'role_changed',
        'mfa_enabled', 'mfa_disabled', 'mfa_failed', 'terms_accepted', 'account_deleted',
        -- plataforma
        'project_created', 'project_verified', 'verification_failed', 'verification_lost',
        'project_deleted', 'contract_imported', 'identity_created', 'identity_deleted',
        'run_started', 'run_cancelled', 'run_finished', 'risk_accepted', 'risk_reverted',
        'destination_blocked', 'package_generated',
        -- mantenimiento
        'events_purged')),
    CONSTRAINT se_detail_size_ck CHECK (pg_column_size(detail) <= 4096),
    CONSTRAINT se_host_hmac_ck   CHECK (host_hmac IS NULL OR octet_length(host_hmac) = 32)
);
CREATE INDEX se_type_time_idx ON platform.security_events(event_type, created_at DESC);
CREATE INDEX se_user_idx      ON platform.security_events(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX se_project_idx   ON platform.security_events(project_id) WHERE project_id IS NOT NULL;
COMMENT ON TABLE platform.security_events IS 'Bitácora de solo inserción (cuentas y plataforma). Solo se borra por retención: purge_security_events, mínimo 180 días.';

-- Identidad del usuario de la petición (RLS) --------------------------------------
CREATE FUNCTION platform.current_app_user_id()
RETURNS UUID LANGUAGE sql STABLE
SET search_path = platform, extensions, pg_temp
AS $$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;

-- Triggers de users ------------------------------------------------------------------
CREATE FUNCTION platform.tg_users_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'id y created_at son inmutables' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        NEW.password_changed_at := now();
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
CREATE TRIGGER users_before_update BEFORE UPDATE ON platform.users
    FOR EACH ROW EXECUTE FUNCTION platform.tg_users_before_update();

-- Nunca queda la plataforma sin administradores (advisory lock contra carreras).
CREATE FUNCTION platform.tg_users_protect_last_admin()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF OLD.role = 'admin' AND (TG_OP = 'DELETE' OR NEW.role IS DISTINCT FROM 'admin') THEN
        PERFORM pg_advisory_xact_lock(hashtext('platform.users.last_admin'));
        IF NOT EXISTS (SELECT 1 FROM platform.users WHERE role = 'admin' AND id <> OLD.id) THEN
            RAISE EXCEPTION 'No se puede eliminar o degradar al último administrador' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN COALESCE(NEW, OLD);
END $$;
CREATE TRIGGER users_protect_last_admin BEFORE UPDATE OF role OR DELETE ON platform.users
    FOR EACH ROW EXECUTE FUNCTION platform.tg_users_protect_last_admin();

-- Un administrador siempre tiene MFA activo.
CREATE FUNCTION platform.tg_users_admin_requires_mfa()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.role = 'admin' AND NEW.mfa_enabled_at IS NULL THEN
        RAISE EXCEPTION 'Un administrador debe tener el segundo factor (MFA) activo' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER users_admin_requires_mfa BEFORE INSERT OR UPDATE OF role, mfa_enabled_at, totp_secret ON platform.users
    FOR EACH ROW EXECUTE FUNCTION platform.tg_users_admin_requires_mfa();

-- Cambiar contraseña o rol revoca todas las sesiones.
CREATE FUNCTION platform.tg_users_revoke_sessions()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_revoked INTEGER;
BEGIN
    UPDATE platform.refresh_tokens SET revoked_at = now() WHERE user_id = NEW.id AND revoked_at IS NULL;
    GET DIAGNOSTICS v_revoked = ROW_COUNT;
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        INSERT INTO platform.security_events (event_type, user_id, detail)
        VALUES ('password_changed', NEW.id, jsonb_build_object('tokens_revoked', v_revoked));
    END IF;
    IF NEW.role IS DISTINCT FROM OLD.role THEN
        INSERT INTO platform.security_events (event_type, user_id, detail)
        VALUES ('role_changed', NEW.id, jsonb_build_object('from', OLD.role, 'to', NEW.role, 'tokens_revoked', v_revoked));
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER users_revoke_sessions AFTER UPDATE ON platform.users FOR EACH ROW
    WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash OR OLD.role IS DISTINCT FROM NEW.role)
    EXECUTE FUNCTION platform.tg_users_revoke_sessions();

-- Baja de cuenta: queda el rastro, solo con el id (sin username ni email).
CREATE FUNCTION platform.tg_users_log_delete()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    INSERT INTO platform.security_events (event_type, user_id, detail)
    VALUES ('account_deleted', OLD.id, jsonb_build_object('role', OLD.role));
    RETURN NULL;
END $$;
CREATE TRIGGER users_log_delete AFTER DELETE ON platform.users
    FOR EACH ROW EXECUTE FUNCTION platform.tg_users_log_delete();

-- refresh_tokens: transiciones de un solo sentido --------------------------------------
CREATE FUNCTION platform.tg_refresh_tokens_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.user_id <> OLD.user_id OR NEW.family_id <> OLD.family_id
       OR NEW.token_hash <> OLD.token_hash OR NEW.expires_at <> OLD.expires_at
       OR NEW.created_at <> OLD.created_at OR NEW.ip IS DISTINCT FROM OLD.ip
       OR NEW.user_agent IS DISTINCT FROM OLD.user_agent THEN
        RAISE EXCEPTION 'Los datos de identidad del refresh token son inmutables' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at THEN
        RAISE EXCEPTION 'used_at solo puede establecerse una vez' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'Un token revocado no puede reactivarse' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.replaced_by IS NOT NULL AND NEW.replaced_by IS DISTINCT FROM OLD.replaced_by THEN
        RAISE EXCEPTION 'replaced_by solo puede establecerse una vez' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER refresh_tokens_before_update BEFORE UPDATE ON platform.refresh_tokens
    FOR EACH ROW EXECUTE FUNCTION platform.tg_refresh_tokens_before_update();

-- Bitácora: solo inserción, con la purga por retención como única excepción ------------
CREATE FUNCTION platform.tg_security_events_immutable()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('kotaro.purging', true) = 'on'
       AND OLD.created_at < now() - interval '180 days' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'security_events es de solo inserción (% bloqueado)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER security_events_no_update_delete BEFORE UPDATE OR DELETE ON platform.security_events
    FOR EACH ROW EXECUTE FUNCTION platform.tg_security_events_immutable();
CREATE TRIGGER security_events_no_truncate BEFORE TRUNCATE ON platform.security_events
    FOR EACH STATEMENT EXECUTE FUNCTION platform.tg_security_events_immutable();

-- Funciones de cuentas (SECURITY INVOKER: no abren privilegios) -------------------------
CREATE FUNCTION platform.register_login_failure(p_user_id UUID, p_ip INET DEFAULT NULL)
RETURNS TIMESTAMPTZ LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_count INTEGER; v_locked TIMESTAMPTZ;
BEGIN
    UPDATE platform.users u
       SET failed_login_count = u.failed_login_count + 1,
           locked_until = CASE WHEN (u.failed_login_count + 1) % 5 = 0 THEN
                   now() + CASE (u.failed_login_count + 1) / 5
                               WHEN 1 THEN interval '1 minute'
                               WHEN 2 THEN interval '5 minutes'
                               ELSE interval '15 minutes' END
               ELSE u.locked_until END
     WHERE u.id = p_user_id
    RETURNING u.failed_login_count, u.locked_until INTO v_count, v_locked;
    IF NOT FOUND THEN RETURN NULL; END IF;

    INSERT INTO platform.security_events (event_type, user_id, ip, detail)
    VALUES ('login_failed', p_user_id, p_ip, jsonb_build_object('failed_count', v_count));
    IF v_count % 5 = 0 THEN
        INSERT INTO platform.security_events (event_type, user_id, ip, detail)
        VALUES ('login_locked', p_user_id, p_ip, jsonb_build_object('failed_count', v_count, 'locked_until', v_locked));
    END IF;
    IF v_locked IS NOT NULL AND v_locked > now() THEN RETURN v_locked; END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION platform.register_login_success(p_user_id UUID, p_ip INET DEFAULT NULL)
RETURNS VOID LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    UPDATE platform.users SET failed_login_count = 0, locked_until = NULL
     WHERE id = p_user_id AND (failed_login_count <> 0 OR locked_until IS NOT NULL);
    INSERT INTO platform.security_events (event_type, user_id, ip) VALUES ('login_success', p_user_id, p_ip);
END $$;

-- Rotación con detección de reuso y contención automática (ADR-004 y ADR-014).
CREATE FUNCTION platform.rotate_refresh_token(
    p_old_jti UUID, p_old_hash TEXT, p_new_jti UUID, p_new_hash TEXT,
    p_new_expires_at TIMESTAMPTZ, p_ip INET DEFAULT NULL, p_user_agent TEXT DEFAULT NULL)
RETURNS TABLE (result TEXT, token_user_id UUID, token_family_id UUID)
LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE r platform.refresh_tokens%ROWTYPE; v_revoked INTEGER;
BEGIN
    SELECT * INTO r FROM platform.refresh_tokens t WHERE t.id = p_old_jti FOR UPDATE;

    IF NOT FOUND OR r.token_hash <> p_old_hash THEN
        INSERT INTO platform.security_events (event_type, user_id, ip, detail)
        VALUES ('token_invalid', r.user_id, p_ip, jsonb_build_object('jti', p_old_jti, 'reason', 'not_found_or_hash'));
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid; RETURN;
    END IF;
    IF r.revoked_at IS NOT NULL THEN
        INSERT INTO platform.security_events (event_type, user_id, ip, detail)
        VALUES ('token_invalid', r.user_id, p_ip, jsonb_build_object('jti', p_old_jti, 'reason', 'revoked'));
        RETURN QUERY SELECT 'invalid'::text, r.user_id, r.family_id; RETURN;
    END IF;
    IF r.used_at IS NOT NULL THEN
        UPDATE platform.refresh_tokens SET revoked_at = now() WHERE user_id = r.user_id AND revoked_at IS NULL;
        GET DIAGNOSTICS v_revoked = ROW_COUNT;
        UPDATE platform.users SET sessions_valid_after = now() WHERE id = r.user_id;
        INSERT INTO platform.security_events (event_type, user_id, ip, detail)
        VALUES ('token_reuse', r.user_id, p_ip, jsonb_build_object('jti', p_old_jti, 'family_id', r.family_id,
                'contained', true, 'refresh_revoked', v_revoked, 'access_tokens', 'invalidated'));
        RETURN QUERY SELECT 'reuse'::text, r.user_id, r.family_id; RETURN;
    END IF;
    IF r.expires_at <= now() THEN
        RETURN QUERY SELECT 'expired'::text, r.user_id, r.family_id; RETURN;
    END IF;

    UPDATE platform.refresh_tokens SET used_at = now() WHERE id = r.id;
    INSERT INTO platform.refresh_tokens (id, user_id, family_id, token_hash, expires_at, ip, user_agent)
    VALUES (p_new_jti, r.user_id, r.family_id, p_new_hash, p_new_expires_at, p_ip, left(p_user_agent, 256));
    UPDATE platform.refresh_tokens SET replaced_by = p_new_jti WHERE id = r.id;
    RETURN QUERY SELECT 'ok'::text, r.user_id, r.family_id;
END $$;

CREATE FUNCTION platform.revoke_token_family(p_family_id UUID)
RETURNS INTEGER LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_count INTEGER; v_user UUID;
BEGIN
    SELECT user_id INTO v_user FROM platform.refresh_tokens WHERE family_id = p_family_id LIMIT 1;
    UPDATE platform.refresh_tokens SET revoked_at = now() WHERE family_id = p_family_id AND revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count > 0 THEN
        INSERT INTO platform.security_events (event_type, user_id, detail)
        VALUES ('tokens_revoked', v_user, jsonb_build_object('family_id', p_family_id, 'count', v_count));
    END IF;
    RETURN v_count;
END $$;

CREATE FUNCTION platform.revoke_user_tokens(p_user_id UUID)
RETURNS INTEGER LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_count INTEGER;
BEGIN
    UPDATE platform.refresh_tokens SET revoked_at = now() WHERE user_id = p_user_id AND revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count > 0 THEN
        INSERT INTO platform.security_events (event_type, user_id, detail)
        VALUES ('tokens_revoked', p_user_id, jsonb_build_object('scope', 'all', 'count', v_count));
    END IF;
    RETURN v_count;
END $$;

-- Mantenimiento (solo platform_owner) ------------------------------------------------------
CREATE FUNCTION platform.purge_expired_refresh_tokens(p_older_than INTERVAL DEFAULT interval '7 days')
RETURNS INTEGER LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_count INTEGER;
BEGIN
    DELETE FROM platform.refresh_tokens
     WHERE expires_at < now() - p_older_than
       AND id NOT IN (SELECT replaced_by FROM platform.refresh_tokens
                       WHERE replaced_by IS NOT NULL AND expires_at >= now() - p_older_than);
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END $$;

CREATE FUNCTION platform.purge_security_events(p_retention INTERVAL DEFAULT interval '180 days')
RETURNS INTEGER LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
DECLARE v_cutoff TIMESTAMPTZ; v_count INTEGER;
BEGIN
    IF p_retention IS NULL OR p_retention < interval '180 days' THEN
        RAISE EXCEPTION 'La retención mínima de la bitácora es 180 days (se pidió %)', p_retention
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    v_cutoff := now() - p_retention;
    PERFORM set_config('kotaro.purging', 'on', true);
    DELETE FROM platform.security_events WHERE created_at < v_cutoff;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    PERFORM set_config('kotaro.purging', 'off', true);
    INSERT INTO platform.security_events (event_type, detail)
    VALUES ('events_purged', jsonb_build_object('deleted', v_count, 'retention', p_retention::text,
                                               'cutoff', v_cutoff, 'by', session_user));
    RETURN v_count;
END $$;

-- Permisos -----------------------------------------------------------------------------------
GRANT SELECT, DELETE ON platform.users TO platform_app;
GRANT INSERT (username, email, password_hash) ON platform.users TO platform_app;
GRANT UPDATE (email, password_hash, failed_login_count, locked_until, sessions_valid_after,
              totp_secret, totp_pending, mfa_enabled_at, totp_last_step,
              terms_accepted_at, terms_version) ON platform.users TO platform_app;

GRANT SELECT ON platform.refresh_tokens TO platform_app;
GRANT INSERT (id, user_id, family_id, token_hash, expires_at, ip, user_agent) ON platform.refresh_tokens TO platform_app;
GRANT UPDATE (used_at, revoked_at, replaced_by) ON platform.refresh_tokens TO platform_app;

-- La API y el worker solo escriben la bitácora; nadie la lee ni la edita desde la app.
GRANT INSERT (event_type, user_id, project_id, ip, path, host_hmac, detail)
    ON platform.security_events TO platform_app, platform_worker;

GRANT EXECUTE ON FUNCTION
    platform.current_app_user_id(),
    platform.register_login_failure(UUID, INET),
    platform.register_login_success(UUID, INET),
    platform.rotate_refresh_token(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, INET, TEXT),
    platform.revoke_token_family(UUID),
    platform.revoke_user_tokens(UUID)
TO platform_app;
GRANT EXECUTE ON FUNCTION platform.current_app_user_id() TO platform_worker;
-- purge_* quedan solo para platform_owner.
