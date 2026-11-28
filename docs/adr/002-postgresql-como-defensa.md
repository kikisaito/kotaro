# ADR-002 · La base de datos como segunda línea de defensa

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.2, 8.3, 8.18; API3, API5

## Contexto

Un bug en la API (un `WHERE` olvidado, una inyección) no debería bastar para comprometer los datos. VAmPI usa SQLite sin ningún control.

## Decisión

PostgreSQL 16 con **roles separados**: `kotaro_owner` (dueño del esquema y migraciones), `kotaro_app` (la API), `kotaro_backup` (solo lectura) y `kotaro_auditor`. `kotaro_app` tiene permisos **por columna** (no puede escribir `users.role`), no tiene DDL ni lectura de la bitácora. Las reglas críticas viven en triggers y funciones (`search_path` fijo): bloqueo de login atómico, último admin, admin con MFA, bitácora inmutable.

## Consecuencias

Una inyección en la API no puede `DROP TABLE` ni hacerse admin. Las migraciones necesitan otro usuario (`migrate` corre como owner). La lógica queda repartida entre Python y SQL, lo que exige probar la BD directamente (`test_db_privileges.py`).

## Alternativas descartadas

Solo controles en la API (un único punto de fallo) o un ORM con un usuario con todos los permisos.
