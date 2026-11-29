-- Fase 12: panel del administrador.
--
-- La app sigue SIN SELECT sobre security_events. El administrador lee la
-- bitácora solo a través de esta función, que comprueba en la propia BD que
-- quien pregunta (app.user_id, el que fija la API en cada transacción) es un
-- admin con el MFA activo. Si la API tuviera un fallo de autorización, la BD
-- seguiría sin entregar la bitácora a un analista.
--
-- La IP se entrega enmascarada (/24 en IPv4, /48 en IPv6): para investigar
-- un incidente alcanza con el bloque; la IP exacta queda para el SIEM.
CREATE FUNCTION platform.admin_audit_log(p_limit integer, p_before_id bigint, p_event_type text,
                                         p_user_id uuid, p_since timestamptz)
RETURNS TABLE (id bigint, created_at timestamptz, event_type text, user_id uuid, project_id uuid,
               ip_block text, path text, detail jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM platform.users u WHERE u.id = platform.current_app_user_id()
                   AND u.role = 'admin' AND u.mfa_enabled_at IS NOT NULL) THEN
        RAISE EXCEPTION 'Solo un administrador con MFA puede leer la bitácora' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        SELECT e.id, e.created_at, e.event_type, e.user_id, e.project_id,
               CASE WHEN e.ip IS NULL THEN NULL
                    WHEN family(e.ip) = 4 THEN host(network(set_masklen(e.ip, 24))) || '/24'
                    ELSE host(network(set_masklen(e.ip, 48))) || '/48' END,
               e.path::text, e.detail
          FROM platform.security_events e
         WHERE (p_before_id IS NULL OR e.id < p_before_id)
           AND (p_event_type IS NULL OR e.event_type = p_event_type)
           AND (p_user_id IS NULL OR e.user_id = p_user_id)
           AND (p_since IS NULL OR e.created_at >= p_since)
         ORDER BY e.id DESC
         LIMIT LEAST(GREATEST(coalesce(p_limit, 50), 1), 200);
END $$;
REVOKE ALL ON FUNCTION platform.admin_audit_log(integer, bigint, text, uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform.admin_audit_log(integer, bigint, text, uuid, timestamptz) TO platform_app;
