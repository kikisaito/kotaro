-- =============================================================================
--  0006 · Identidades: la API genera el id antes de insertar (fase 5)
-- =============================================================================
--  La credencial se cifra con el id de la identidad como dato asociado (AAD):
--  así no se puede copiar a otra fila. Para eso la API necesita conocer el id
--  antes del INSERT y escribirlo. Mismo patrón que los libros del laboratorio
--  (hardened/migrations/versions/0003).
GRANT INSERT (id) ON platform.identities TO platform_app;
