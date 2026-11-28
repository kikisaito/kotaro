# Política y procedimiento de respaldos

Cubre ISO/IEC 27002:2022 **8.13** (respaldo de la información) y **5.30** (preparación de las TIC para la continuidad), y el requisito de "copias de seguridad verificadas con la regla 3-2-1" del checklist. Basado en la ADR-003 del proyecto hindama.

## 1. Qué, cuándo y cuánto

| Aspecto | Valor | Por qué |
|---|---|---|
| Qué se respalda | La BD completa (`pg_dump` en formato custom): esquema, datos, triggers, RLS, permisos y versión de Alembic | Es la única fuente de verdad. El código y la configuración ya están en git |
| Qué **no** | `.env`, la llave `DATA_ENCRYPTION_KEY` y la llave privada de `age` | Viajan aparte (ver sección 4): un respaldo robado no debe traer consigo cómo descifrarlo |
| Frecuencia | Diaria (programada, sección 6) | **RPO** de 24 h como máximo |
| Retención | 7 copias, en local y en el sitio externo (`BACKUP_RETENTION`) | Una semana para detectar una corrupción o un borrado; los datos borrados desaparecen de los respaldos en ≤ 7 días |
| Restauración | Verificada automáticamente en cada push (CI) y manualmente con `bash scripts/restore-test.sh` | Un respaldo que nunca se restauró no está probado |
| **RTO** medido | ~1 s para la BD de la demo (51 KB); 1 s para 2,1 MB con 3 221 usuarios y 16 031 tokens | Crece con el tamaño; se mide en cada restauración verificada |

## 2. Regla 3-2-1

| | Dónde | Medio |
|---|---|---|
| **Copia 1** | La BD viva (volumen Docker `pgdata`) | Volumen de Docker |
| **Copia 2** | `./backups/data/` en el host | Sistema de archivos del host, fuera de Docker |
| **Copia 3 (fuera del sitio)** | Almacenamiento S3 vía `rclone` | En la demo, el servicio `offsite` (`rclone serve s3` con su propio volumen). En producción, las mismas variables `RCLONE_CONFIG_OFFSITE_*` apuntan a un bucket S3 o a Google Drive **fuera del servidor** |

Cada copia externa se verifica con `rclone check` (tamaño y hash) después de subirla. Si el destino falla, el respaldo **termina con error** (no se queda reintentando).

## 3. Cómo se protege cada respaldo

| Riesgo | Control |
|---|---|
| Robo del archivo de respaldo | Cifrado con **age** (X25519) usando la llave **pública**: el servidor puede cifrar pero no descifrar. Sin la llave privada, el archivo es ilegible |
| El volcado en claro queda en disco | `pg_dump \| age` en streaming: el texto en claro nunca toca el disco, ni al respaldar ni al restaurar |
| Archivo alterado o corrupto | SHA-256 junto a cada respaldo, comprobado antes de restaurar. Además, age autentica el contenido |
| Credenciales de respaldo filtradas | Rol `kotaro_backup` de **solo lectura** (`default_transaction_read_only`, máximo 2 conexiones): no puede modificar ni borrar nada (probado en `test_backup_role.py`) |
| Respaldo que "parece bien" pero no sirve | Restauración verificada en una BD desechable: versión del esquema, conteos, RLS, triggers, bitácora de solo inserción, permisos por columna y "ningún admin sin MFA" |
| Datos sensibles dentro del respaldo | Contraseñas en argon2id; secretos de los libros y secretos TOTP cifrados con AES-256-GCM y `DATA_ENCRYPTION_KEY`, que no está en el respaldo. Un respaldo descifrado con la llave de age sigue sin mostrar los secretos |

## 4. Llaves

| Llave | Dónde vive | Si se pierde | Si se filtra |
|---|---|---|---|
| Privada de `age` (`backups/keys/kotaro-backup.key`) | En el equipo que restaura **y una copia fuera de línea** (gestor de contraseñas, USB cifrado o papel en un sobre) | Los respaldos son inservibles | Quien tenga además un respaldo puede leerlo: hay que generar una llave nueva y rehacer los respaldos |
| Pública de `age` (`BACKUP_AGE_RECIPIENT`) | `.env` del servidor | Se regenera desde la privada | Sin riesgo: solo sirve para cifrar |
| `DATA_ENCRYPTION_KEY` | `.env` del servidor **y una copia fuera de línea junto a la llave de age** | Los secretos de los libros y los TOTP restaurados quedan **ilegibles**: es tan crítica como la llave de age | Rotarla (versión 2) y volver a cifrar |

`bash scripts/gen-backup-key.sh` genera el par de llaves (una vez) y nunca reemplaza una existente.

## 5. Procedimiento de restauración (incidente real)

1. Elegir el respaldo: el más reciente anterior al incidente (`backups/data/` o el sitio externo con `rclone copy offsite:kotaro-backups/<archivo> backups/data/`).
2. Verificarlo: `bash scripts/restore-test.sh <archivo>`. Debe terminar en `VERIFICADA`.
3. Restaurar en producción. Con la API detenida (`docker compose stop api`), como superusuario:

   ```bash
   age -d -i backups/keys/kotaro-backup.key backups/data/<archivo> \
     | docker compose exec -T -e PGPASSWORD="$POSTGRES_PASSWORD" db \
         pg_restore -h 127.0.0.1 -U "$POSTGRES_USER" -d kotaro --clean --if-exists --exit-on-error
   ```

4. `docker compose start api`, comprobar `/health/ready` y registrar el incidente (qué se perdió entre el respaldo y la caída).

## 6. Programación

Diaria, con el planificador del sistema:

```bash
# Linux (cron): todos los días a las 03:00
0 3 * * * cd /ruta/a/kotaro && docker compose --profile backup run --rm backup >> backups/backup.log 2>&1
```

En Windows, el Programador de tareas con la acción `docker compose --profile backup run --rm backup`, iniciada en la carpeta del proyecto. Una vez por semana conviene ejecutar también `bash scripts/restore-test.sh`.

## 7. Pruebas

| Prueba | Resultado |
|---|---|
| Respaldo + copia externa verificada | 2,1 MB en 1 s; `rclone check` OK |
| Restauración verificada (14 comprobaciones) | Todas OK, en 1 s |
| Respaldo con 1 bit alterado | Rechazado: "SHA-256 no coincide" |
| Llave privada equivocada | Rechazado por age: "no identity matched any of the recipients" |
| Retención 2 | 2 copias locales y 2 externas, las más antiguas borradas |
| Destino externo caído | El respaldo termina con error en lugar de colgarse (límites de reintentos de rclone) |
| Rol `kotaro_backup` | Lee todo (incluidos los libros, pese a RLS); no puede insertar, actualizar, borrar, crear ni desactivar el modo de solo lectura (`test_backup_role.py`) |
| BD nueva desde cero | `02_backup_role.sql` crea el rol al inicializar el volumen; respaldo y restauración OK |
| CI | El job `e2e` respalda y restaura en cada push |
