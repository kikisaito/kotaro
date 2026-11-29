-- Fase 9: la huella de un hallazgo incluye la regla del escáner.
--
-- ZAP y Nuclei reportan cientos de reglas distintas con un único tipo de hallazgo
-- (zap.alert, nuclei.template_match). Sin la regla en la huella, dos alertas
-- distintas sobre la misma operación serían "el mismo hallazgo". Para los módulos
-- propios la regla queda vacía: el tipo ya la identifica.
ALTER TABLE platform.findings ADD COLUMN rule TEXT NOT NULL DEFAULT '';
ALTER TABLE platform.findings ADD CONSTRAINT fd_rule_ck CHECK (length(rule) <= 200);
ALTER TABLE platform.findings DROP CONSTRAINT fd_fingerprint_uk;
ALTER TABLE platform.findings ADD CONSTRAINT fd_fingerprint_uk
    UNIQUE NULLS NOT DISTINCT (project_id, module, finding_type, rule, operation_id, identity_id);

-- La celda de results que cubre el hallazgo (para resolverlo solo si se volvió a
-- evaluar esa misma comprobación: cabeceras, CORS, un parámetro concreto...).
ALTER TABLE platform.findings ADD COLUMN cell_variant TEXT NOT NULL DEFAULT '';
ALTER TABLE platform.findings ADD CONSTRAINT fd_cell_variant_ck CHECK (length(cell_variant) <= 100);

CREATE OR REPLACE FUNCTION platform.tg_findings_before_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = platform, extensions, pg_temp
AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.project_id <> OLD.project_id OR NEW.module <> OLD.module
       OR NEW.finding_type <> OLD.finding_type OR NEW.rule <> OLD.rule OR NEW.cell_variant <> OLD.cell_variant
       OR NEW.operation_id IS DISTINCT FROM OLD.operation_id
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
