-- Fase 7: un módulo evalúa varias comprobaciones para la misma operación e identidad
-- (las cuatro de configuración, un parámetro por celda en inyección SQL...).
-- `variant` las distingue; sin ella, la clave única descartaba todas menos la primera.
ALTER TABLE platform.results ADD COLUMN variant TEXT NOT NULL DEFAULT '';
ALTER TABLE platform.results ADD CONSTRAINT res_variant_ck CHECK (length(variant) <= 100);
ALTER TABLE platform.results DROP CONSTRAINT res_cell_uk;
ALTER TABLE platform.results ADD CONSTRAINT res_cell_uk
    UNIQUE NULLS NOT DISTINCT (run_id, module, operation_id, identity_id, variant);
