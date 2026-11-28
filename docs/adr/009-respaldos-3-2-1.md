# ADR-009 · Respaldos 3-2-1 cifrados con age y restauración verificada

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.13, 5.30

## Contexto

Sin respaldos no hay recuperación ante ransomware, borrados o errores. Basado en la ADR-003 de hindama.

## Decisión

`pg_dump` como `kotaro_backup` (solo lectura), cifrado con **age** (llave pública en el servidor, privada fuera), SHA-256 y manifiesto, copia local y fuera del sitio con rclone, retención de 7. **Cada push restaura** el último respaldo en una BD efímera y verifica esquema, conteos y roles.

## Consecuencias

Un respaldo robado no sirve sin la llave privada. Un respaldo que no restaura se detecta en el CI, no durante un incidente.

## Alternativas descartadas

Volúmenes de Docker copiados en caliente (inconsistentes) o respaldos sin cifrar.
