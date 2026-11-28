# ADR-015 · Kotaro pasa a ser una plataforma de auditoría de APIs

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Plan**: [`PLAN-plataforma.md`](../../PLAN-plataforma.md)

## Contexto

Hasta ahora Kotaro demostraba el hardening de **una** API (la nuestra, frente a VAmPI). El objetivo nuevo es que cualquier persona registre **su** API, la audite y reciba recomendaciones de hardening y un paquete de protección. Hindama ([docs](https://github.com/The-Tito/hindama-docs)) resolvió el mismo problema y aporta un modelo de dominio probado.

## Decisión

1. **Una aplicación nueva, `plataforma/`**, con su propia API Flask, su worker del motor y su base de datos. Las cuatro decisiones de alcance (destinos verificados más modo laboratorio, motor híbrido, recomendaciones más paquete, Flask) están en la sección 1 del plan.
2. **`hardened/` y `vulnerable/` quedan como laboratorio**, congelados: son los objetivos contra los que se mide el motor. No se mueven de carpeta, para no romper el CI, los scripts ni los informes ya publicados.
3. **La plataforma tiene su propia copia de la infraestructura común** (configuración, BD, errores, logs, cabeceras y, desde la fase 2, la autenticación), en lugar de una biblioteca compartida con el laboratorio. La API del laboratorio debe seguir siendo exactamente la que se midió: si la plataforma cambia su autenticación, el objetivo no debe cambiar con ella.
4. **Una instancia de PostgreSQL aparte (`platform-db`)**, no otra base dentro de la del laboratorio. El laboratorio es un blanco que el motor ataca a propósito; la base que guarda las credenciales cifradas de los usuarios no debe compartir servidor con él.
5. Roles de la BD nueva: `platform_owner` (migraciones), `platform_app` (API) y `platform_worker` (motor), con el mismo patrón de privilegios mínimos que el laboratorio.

## Consecuencias

- Código duplicado entre `hardened/app` y `plataforma/app` en la infraestructura común. Es deliberado (punto 3); si un fallo de seguridad aparece en una copia, se revisa la otra (lo exige la política de parches).
- El CI corre dos suites: la del laboratorio (sin cambios) y la de la plataforma.
- La plataforma se publica en su propio gateway (`127.0.0.1:9443`), separado del laboratorio (`:8443`).

## Alternativas descartadas

- **Reutilizar la API endurecida como plataforma**: mezclaría el blanco de las pruebas con la herramienta que lo prueba.
- **Biblioteca compartida (`libs/`)**: menos duplicación, pero cada cambio de la plataforma alteraría el laboratorio.
- **Misma instancia de PostgreSQL con otra base**: menos contenedores, pero comparte superusuario, memoria y superficie con un blanco atacado a propósito.
