# Políticas de seguridad

ISO/IEC 27002:2022 **5.1** (políticas), **5.2** (roles y responsabilidades), **5.3** (segregación de funciones) y **5.36** (cumplimiento de las políticas). Complementan la [política de respaldos](respaldos.md) y el [plan de respuesta a incidentes](respuesta-incidentes.md).

Cada política dice qué se exige, quién responde, con qué frecuencia, y **cómo se comprueba**. Cuando hay un control automático, la política lo nombra: una regla que nadie verifica es solo un deseo.

## 0. Roles

El proyecto lo mantiene hoy una sola persona, que asume todos los roles. Se separan igual para que la asignación sea inmediata cuando haya equipo y para dejar clara la segregación que ya existe en el sistema.

| Rol | Responsabilidad | Acceso técnico |
|---|---|---|
| **Responsable de seguridad** | Aprueba las políticas, revisa el reporte de seguridad semanal, decide la severidad de un incidente y su cierre | Lectura de la bitácora (`kotaro_auditor`); `scripts/ir/report.sh` |
| **Administrador de plataforma** | Despliega, aplica parches, gestiona secretos y llaves, ejecuta respaldos y restauraciones, contiene incidentes | `.env`, llaves, Docker, `kotaro_owner` |
| **Desarrollador** | Cambia el código por pull request; mantiene las pruebas | Repositorio; nunca secretos de producción |
| **Administrador de la aplicación** | Gestiona usuarios desde la API (`DELETE /users/v1/...`) | Rol `admin` en la API, con MFA obligatorio |

**Segregación que el sistema ya impone**: la API (`kotaro_app`) no puede crear tablas, escribir roles ni leer la bitácora; el respaldo (`kotaro_backup`) solo lee; la auditoría (`kotaro_auditor`) solo lee la bitácora; ni el dueño del esquema puede alterar la bitácora o crear un admin sin MFA. **Pendiente organizacional**: que el código que llega a `main` lo revise alguien distinto de quien lo escribió (rama protegida con revisión obligatoria).

## 1. Política de control de acceso

**Objetivo**: que cada persona y cada componente tenga solo el acceso que necesita, y que el acceso privilegiado exija más que una contraseña (ISO 27002 5.15–5.18, 8.2, 8.3, 8.5).

| Regla | Comprobación |
|---|---|
| **Mínimo privilegio** para cada componente: la API, las migraciones, el respaldo y la auditoría usan roles de BD distintos, con permisos columna por columna | `test_db_privileges.py`, `test_backup_role.py` (CI) |
| Los usuarios solo ven y modifican **sus** datos (RLS + verificación en la API) | Newman (BOLA 3/3), `test_security_access.py` |
| **Contraseñas**: mínimo 12 caracteres, guardadas con argon2id; bloqueo progresivo tras 5 fallos | `test_security_auth.py`, k6 (429 en el 6º intento) |
| **MFA obligatorio para administradores**, exigido por la API (sesión con `otp`) y por la BD (trigger) | `test_mfa.py` |
| El rol de administrador se asigna **solo** con acceso directo a la BD (`kotaro_owner`) y solo a cuentas con MFA activo; la API no puede conceder roles | Trigger `users_admin_requires_mfa`; `kotaro_app` sin permiso sobre `role` |
| Sesiones cortas: access token de 15 min, refresh rotatorio con detección de reuso; cambiar la contraseña o activar el MFA cierra todas las sesiones | `test_security_auth.py`, `test_mfa.py` |
| **Altas, bajas y cambios**: una baja de personal implica, el mismo día, `scripts/ir/revoke-user.sh` y borrar o degradar su cuenta | Bitácora (`user_deleted`, `tokens_revoked`) |
| **Revisión de accesos**: mensual, el responsable de seguridad revisa quién es admin y quién tiene acceso al servidor y a las llaves | Consulta: `SELECT username, mfa_enabled_at FROM kotaro.users WHERE role = 'admin'` |
| La BD, la API y el almacenamiento externo no se publican; solo Nginx, en 127.0.0.1:8443 | `docker-compose.yml`; prueba de resiliencia |

## 2. Política de gestión de vulnerabilidades y parches

**Objetivo**: detectar y corregir vulnerabilidades conocidas en el código, las dependencias y las imágenes antes de que se puedan explotar (ISO 27002 8.8, 8.19, 8.32).

| Regla | Comprobación |
|---|---|
| **Cada cambio** pasa por el CI: Semgrep (código), `pip-audit` (dependencias de Python), Trivy (imágenes de la API, la BD y el respaldo, y el Dockerfile), gitleaks (secretos), pruebas y ZAP. Un hallazgo bloquea el cambio | Workflow `security` |
| **Escaneo semanal** aunque no haya cambios (las vulnerabilidades nuevas aparecen sin tocar el código): ejecutar el workflow a mano (`workflow_dispatch`) o programarlo | Historial de ejecuciones del CI |
| Las imágenes aplican los **parches del sistema** en cada build (`apk upgrade`, `apt-get upgrade`) | Dockerfiles; Trivy |
| Las dependencias se **fijan** por versión exacta (`requirements.txt`) y las actions de CI por commit SHA | Revisión de los archivos |

**Plazos de corrección** (desde que se conoce la vulnerabilidad con corrección disponible):

| Severidad | Plazo | Ejemplo real de este proyecto |
|---|---|---|
| Crítica | 48 horas | `gosu` en la imagen de PostgreSQL (1 CRITICAL): corregido el mismo día |
| Alta | 7 días | `libzstd1` CVE-2026-124851: corregido el mismo día |
| Media | 30 días | — |
| Baja | En la siguiente actualización planificada | — |

Si no hay corrección disponible, el responsable de seguridad documenta el riesgo, la mitigación temporal y la fecha de revisión. **Excepciones**: solo por escrito (en `docs/cumplimiento.md`), con fecha de vencimiento. Vigentes: 3 en imágenes de terceros del SIEM, sin corrección publicada, que vencen el 2026-12-05 ([`cumplimiento.md`](cumplimiento.md#12-implementado-siem-prioridad-7), `siem/trivyignore.yaml`).

## 3. Política de secretos y llaves criptográficas

**Objetivo**: que ningún secreto llegue al repositorio, que cada uno se pueda rotar y que perder uno no sea catastrófico (ISO 27002 5.17, 8.24).

| Secreto | Dónde vive | Copia fuera de línea | Rotación |
|---|---|---|---|
| `JWT_SECRET` | `.env` del servidor | No hace falta | Cambiarlo invalida todas las sesiones (todos vuelven a iniciar sesión). Ante sospecha de fuga: de inmediato |
| Contraseñas de la BD (`*_DB_PASSWORD`) | `.env` | No hace falta | `ALTER ROLE ... PASSWORD` + `.env` + reinicio. Ante sospecha: de inmediato |
| `DATA_ENCRYPTION_KEY` | `.env` | **Sí**, junto a la llave de age | Versión nueva de la llave y recifrado (el formato ya incluye la versión). Si se pierde, los datos cifrados son irrecuperables |
| Llave privada de age | Equipo de quien restaura | **Sí** | Llave nueva y respaldos nuevos; destruir los anteriores |
| Secreto TOTP del admin | App de autenticación del admin; `.env` solo en desarrollo | — | Nuevo `/mfa/setup` |

| Regla | Comprobación |
|---|---|
| Ningún secreto en git: `.env`, llaves y respaldos están en `.gitignore` | gitleaks sobre todo el historial (CI) y `pre-commit` |
| Los secretos se generan aleatorios (`scripts/gen-env.py`, `gen-backup-key.sh`), con longitud mínima que la app exige al arrancar | `config.py` (la app no arranca con secretos débiles) |
| Los secretos nunca se registran: los logs y la bitácora descartan campos sensibles | `test_security_limits.py` (logs sin secretos) |

## 4. Política de retención de datos

**Objetivo**: conservar cada dato el tiempo que hace falta y no más (ISO 27002 5.34 minimización, 8.10 eliminación de información), sin perder la evidencia que necesita la respuesta a incidentes. Decisión en [ADR-011](adr/011-retencion-de-la-bitacora.md).

| Dato | Retención | Cómo se elimina | Comprobación |
|---|---|---|---|
| Bitácora `security_events` (incluye IPs) | **180 días** (mínimo, exigido por la BD) | `kotaro.purge_security_events()` vía `scripts/maintenance.sh` (cron diario); cada purga queda registrada (`events_purged`) | `test_retention.py` (16 pruebas) |
| Refresh tokens | Hasta 7 días después de vencer | `purge_expired_refresh_tokens()` en el mismo script | `01_init.sql` §6.6 |
| Respaldos | 7 copias (local y externo) | Rotación automática del servicio `backup` | [`respaldos.md`](respaldos.md) |
| Logs de los contenedores | Hasta que se recrea el contenedor | Docker | — |
| Copia en el SIEM (bitácora, logs de Nginx, alertas) | **180 días**, igual que la bitácora | Compactador de Loki (`retention_period`) | `siem/loki.yaml` |
| Cuentas y libros | Mientras exista la cuenta | `DELETE /users/v1/{username}` (admin); sus eventos quedan sin `user_id` | `test_functional.py` |

| Regla | Comprobación |
|---|---|
| Nadie puede bajar la retención de la bitácora por debajo de 180 días ni borrar eventos recientes, tampoco el owner | Trigger `tg_security_events_immutable` + `test_retention.py` |
| Con un incidente abierto, **se exporta la evidencia antes** de que cumpla 180 días ([`respuesta-incidentes.md`](respuesta-incidentes.md#5-evidencias)) | Informe del incidente |
| Un dato purgado desaparece también de los respaldos en ≤ 7 días | Retención de los respaldos |

## 5. Revisión de las políticas

El responsable de seguridad las revisa **cada 6 meses** o después de un incidente de severidad alta o crítica, y anota la fecha y los cambios al final de este documento.

| Fecha | Cambio |
|---|---|
| 2026-11-28 | Versión inicial |
| 2026-11-28 | Política de retención de datos (sección 4) |
| 2026-11-28 | Retención de la copia del SIEM; primeras excepciones a la política de parches |
