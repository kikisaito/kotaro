-- =============================================================================
--  0007 · FK internas del proyecto en cascada (encontrado en la fase 6)
-- =============================================================================
--  Al borrar un proyecto (o una cuenta, y con ella sus proyectos), PostgreSQL
--  recorre la cascada en un orden que no se elige: podía intentar borrar una
--  identidad antes que los resultados que la referencian, y la FK NO ACTION
--  lo impedía ("violates foreign key constraint res_id_fk"). Lo destapó la
--  prueba en vivo contra el laboratorio, con resultados reales.
--
--  Estas filas solo se borran físicamente en la cascada del proyecto: las
--  identidades tienen baja lógica, las operaciones se retiran, las ejecuciones
--  y las versiones del contrato no se borran. Por eso CASCADE es seguro: no
--  abre una vía nueva para perder datos.
DO $$
DECLARE
    fk RECORD;
BEGIN
    FOR fk IN SELECT * FROM (VALUES
        ('results',           'res_op_fk',      '(project_id, operation_id)',        'operations(project_id, id)'),
        ('results',           'res_id_fk',      '(project_id, identity_id)',         'identities(project_id, id)'),
        ('created_resources', 'cr_op_fk',       '(project_id, operation_id)',        'operations(project_id, id)'),
        ('findings',          'fd_op_fk',       '(project_id, operation_id)',        'operations(project_id, id)'),
        ('findings',          'fd_id_fk',       '(project_id, identity_id)',         'identities(project_id, id)'),
        ('findings',          'fd_first_fk',    '(project_id, first_run_id)',        'runs(project_id, id)'),
        ('findings',          'fd_last_fk',     '(project_id, last_run_id)',         'runs(project_id, id)'),
        ('runs',              'runs_cv_fk',     '(project_id, contract_version_id)', 'contract_versions(project_id, id)'),
        ('runs',              'runs_source_fk', '(project_id, source_run_id)',       'runs(project_id, id)'),
        ('identities',        'id_login_op_fk', '(project_id, login_operation_id)',  'operations(project_id, id)')
    ) AS t(tbl, name, cols, ref)
    LOOP
        EXECUTE format('ALTER TABLE platform.%I DROP CONSTRAINT %I', fk.tbl, fk.name);
        EXECUTE format('ALTER TABLE platform.%I ADD CONSTRAINT %I FOREIGN KEY %s REFERENCES platform.%s ON DELETE CASCADE',
                       fk.tbl, fk.name, fk.cols, fk.ref);
    END LOOP;
END $$;
