# Plan de respuesta a incidentes

ISO/IEC 27002:2022 **5.24** (planificación), **5.25** (evaluación de eventos), **5.26** (respuesta), **5.27** (aprendizaje) y **5.28** (recolección de evidencias). Estructura basada en NIST SP 800-61. Los roles están en [`politicas.md`](politicas.md#0-roles).

## 1. Ciclo

| Fase | Qué se hace | Herramienta |
|---|---|---|
| **Preparación** | Este plan, los playbooks, las herramientas probadas y los simulacros periódicos | `scripts/ir/`, sección 6 |
| **Detección y análisis** | Las alertas llegan solas del SIEM; confirmar si es un incidente y clasificarlo | `bash scripts/siem/alerts.sh` (alertas activas, con su playbook); `bash scripts/ir/report.sh [horas]`; Grafana |
| **Contención** | Cortar el daño sin destruir evidencia | `scripts/ir/revoke-user.sh`, `scripts/ir/block-ip.sh`, `docker compose stop api` |
| **Erradicación y recuperación** | Eliminar la causa (rotar secretos, corregir y desplegar) y volver a la normalidad | Playbooks; [`respaldos.md`](respaldos.md) para restaurar |
| **Lecciones aprendidas** | Informe con cronología, causa raíz y acciones; actualizar controles, pruebas y este plan | Plantilla de la sección 7 |

## 2. Clasificación

| Severidad | Criterio | Ejemplos | Respuesta |
|---|---|---|---|
| **Crítica** | Acceso no autorizado confirmado a datos o a una cuenta de admin, o fuga de un secreto del sistema | Reuso de refresh token de un admin, `JWT_SECRET` filtrado | Inmediata; contención en < 15 min |
| **Alta** | Ataque en curso con posibilidad de éxito, o pérdida de servicio | Fuerza bruta distribuida, BD caída | < 1 hora |
| **Media** | Ataque frenado por los controles, sin evidencia de éxito | Fuerza bruta desde una IP (frenada en el 6º intento) | Mismo día |
| **Baja** | Evento aislado, sin intento sostenido | Algunos logins fallidos | Revisión semanal |

**Métricas** que se registran en cada incidente: **MTTD** (tiempo hasta detectarlo) y **MTTR** (tiempo hasta contenerlo).

## 3. Fuentes de detección

| Fuente | Qué contiene | Cómo consultarla |
|---|---|---|
| Bitácora `kotaro.security_events` | Eventos de seguridad, **inmutable** (ni el dueño del esquema puede alterarla): `login_failed`, `login_locked`, `login_success`, `token_reuse`, `token_invalid`, `access_denied`, `rate_limited`, `mfa_*`, `password_changed`, `role_changed`, `user_deleted`, `tokens_revoked` | `scripts/ir/report.sh`; SQL de la sección 5 |
| Logs JSON de la API | Los mismos eventos más los errores, con `request_id` | `docker compose logs api` |
| Logs JSON de Nginx | Cada petición con IP real, estado, tiempos y `request_id` | `docker compose logs nginx` |
| **SIEM** (Vector → Loki → Alertmanager, [ADR-013](adr/013-siem-loki-vector-alertmanager.md)) | Copia externa de la bitácora y de los logs de Nginx; 11 reglas evaluadas cada 15 s: las de `report.sh` más integridad de la bitácora, SIEM sin datos, escaneo y errores 5xx. Cada alerta indica su playbook | `bash scripts/siem/alerts.sh` (código 2 si hay críticas o altas); Grafana (`--profile siem-ui`) |
| Reglas de alerta de `report.sh` | Reuso de tokens; ≥ 10 fallos desde una IP; ≥ 5 IPs contra una cuenta; ≥ 3 eventos sobre un admin; ≥ 3 cuentas bloqueadas; ≥ 50 activaciones del rate limiting | Código de salida 2; útil sin el SIEM y para el análisis detallado |

El `request_id` es el mismo en Nginx, en la API y en la respuesta al cliente: permite seguir una petición de punta a punta.

## 4. Playbooks

### PB-1 · Reuso de refresh token (posible robo de sesión) — Crítica

**Señal**: alerta `Reuso de refresh token` / evento `token_reuse`.
**Qué ya hizo el sistema** (contención automática, [ADR-014](adr/014-contencion-automatica-del-reuso.md)): en el mismo instante del reuso revocó todos los refresh tokens de la cuenta e invalidó todos sus access tokens, **también el del atacante**. El evento `token_reuse` lo indica con `contained: true`.

1. **Analizar**: `bash scripts/ir/report.sh 24`, sección "Reuso de refresh tokens". **Ojo**: `ip_reuso` suele ser la **víctima** (su app refresca con el token que le robaron); el atacante aparece en `otras_ips_de_la_sesion`. Buscar en los logs de Nginx las peticiones de esas IPs (lección del simulacro SIM-2026-001).
2. **Completar la contención**: las sesiones ya están cortadas. Bloquear la IP de `otras_ips_de_la_sesion`: `bash scripts/ir/block-ip.sh <ip> "PB-1 INC-xxx"`. Solo si se sospecha que el atacante también tiene la contraseña: `bash scripts/ir/revoke-user.sh <usuario> 60` (bloquea la cuenta mientras se cambia).
3. **Erradicar**: el usuario cambia su contraseña al recuperar el acceso. Si es admin, además un nuevo `/mfa/setup`.
4. **Recuperar**: comprobar que no haya nuevos `token_reuse` en 24 h.

### PB-2 · Fuerza bruta o relleno de credenciales — Media/Alta

**Señal**: alertas `Fuerza bruta desde <ip>` o `Ataque distribuido`; eventos `login_failed`, `login_locked`, `rate_limited`.
**Qué ya hizo el sistema**: 429 a partir del 6º intento por IP y por username, y bloqueo progresivo de la cuenta (1, 5 y 15 min).

1. **Analizar**: ¿una IP o muchas? ¿una cuenta o muchas? La sección "Cuentas más atacadas" de `report.sh` incluye los intentos que el rate limiting ya cortó. ¿Hubo algún `login_success` **en la cuenta atacada** desde esas IPs? Si lo hubo, pasar a PB-1 para esa cuenta.
2. **Contener**: bloquear con `block-ip.sh` las IPs atacantes **sin historial de accesos legítimos**. Las que sí lo tienen (la propia víctima, un NAT compartido) van a **revisión manual**: bloquearlas podría dejar fuera a usuarios legítimos (lección del simulacro SIM-2026-002). Bloquear por red (`/24`) solo tras revisarla.
3. **Erradicar**: si una cuenta cayó, cambio de contraseña. Si el ataque persiste desde muchas IPs, valorar un límite global de logins en Nginx (hallazgo C1 de [`pruebas-estres.md`](pruebas-estres.md)).
4. **Recuperar**: quitar los bloqueos temporales al cerrar el incidente (`block-ip.sh --remove`).

### PB-3 · Ataque a una cuenta de administrador — Crítica

**Señal**: alerta `Intentos sobre una cuenta de admin`; eventos `mfa_failed` o `access_denied` con motivo `admin_mfa_required`.
**Contexto**: un admin necesita contraseña **y** código TOTP. Un `mfa_failed` en un admin significa que **la contraseña ya es correcta**.

1. **Contener de inmediato**: `revoke-user.sh <admin> 240` y `block-ip.sh <ip>`.
2. **Erradicar**: cambio de contraseña y nuevo secreto TOTP. Revisar en la bitácora todas las acciones del admin (`user_deleted`, `role_changed`) desde la última actividad legítima.
3. **Recuperar**: si hubo borrados no autorizados, restaurar desde el respaldo (PB-5).

### PB-4 · Fuga de un secreto del sistema — Crítica

**Señal**: gitleaks en el CI, un secreto visto fuera de lugar o el aviso de un tercero.

| Secreto | Contención y erradicación |
|---|---|
| `JWT_SECRET` | Generar uno nuevo en `.env` y `docker compose up -d api`. Todas las sesiones quedan inválidas: quien tuviera el secreto ya no puede forjar tokens |
| Contraseña de BD | `ALTER ROLE <rol> PASSWORD '...'` como superusuario, actualizar `.env` y reiniciar los servicios que lo usan |
| `DATA_ENCRYPTION_KEY` | Llave nueva (versión 2), recifrar las filas y retirar la anterior. Rotar también los secretos TOTP |
| Llave privada de age | Llave nueva (`gen-backup-key.sh` con otra ruta), respaldos nuevos y destruir los anteriores (local y externos) |
| Secreto en el historial de git | Rotarlo **primero** (la reescritura del historial no lo des-publica), después limpiarlo |

### PB-5 · Pérdida o corrupción de datos, o BD caída — Alta

**Señal**: `/health/ready` responde 503, errores de la BD en los logs, o datos borrados sin autorización.

1. **Contener**: `docker compose stop api` si hay escrituras dañinas en curso.
2. **Recuperar**: procedimiento de [`respaldos.md`](respaldos.md#5-procedimiento-de-restauración-incidente-real): elegir el respaldo, verificarlo con `restore-test.sh` y restaurar.
3. Registrar qué datos se perdieron entre el respaldo y el incidente (RPO real).

### PB-7 · Manipulación de la bitácora — Crítica

**Señal**: alerta `IntegridadDeLaBitacora` (motivo `triggers_disabled`, `events_deleted`, `events_modified` o `log_rewound`).
**Contexto**: alguien con permisos de dueño sobre la BD intenta borrar sus huellas. La copia del SIEM (Loki) conserva los eventos tal como eran.

1. **No tocar la BD** más que para contener. Exportar ya la copia del SIEM del periodo (es la evidencia válida) y la lista de ids que reporta la alerta.
2. **Contener**: reactivar los triggers (`ALTER TABLE kotaro.security_events ENABLE TRIGGER USER`) y rotar la contraseña de `kotaro_owner` y de cualquier rol con acceso (PB-4). Revisar quién se conectó como owner (`pg_stat_activity`, logs de la BD).
3. **Analizar**: comparar la copia de Loki con la BD para saber qué se quiso ocultar, y tratar eso como un incidente aparte (PB-1, PB-3…).
4. **Recuperar**: si faltan datos de negocio, restaurar desde el respaldo (PB-5).

### PB-6 · Vulnerabilidad en una dependencia o imagen — según severidad

**Señal**: `pip-audit` o Trivy fallan en el CI.
Aplicar los plazos de la [política de parches](politicas.md#2-política-de-gestión-de-vulnerabilidades-y-parches). Si la vulnerabilidad es explotable en este sistema antes de poder parchear, mitigar (desactivar la función, bloquear en Nginx) y documentarlo.

## 5. Evidencias

- **No borrar ni reiniciar** nada antes de copiar la evidencia: la bitácora es inmutable, pero los logs de los contenedores se pierden al recrearlos.
- Copiar los logs: `docker compose logs --no-color api nginx > incidentes/INC-xxx/logs.txt`.
- Exportar los eventos del periodo (como `kotaro_owner`):

  ```sql
  \copy (SELECT * FROM kotaro.security_events WHERE created_at BETWEEN '<desde>' AND '<hasta>' ORDER BY id) TO 'eventos.csv' CSV HEADER
  ```

- La copia de la bitácora en el SIEM (Loki) es evidencia independiente de la BD: exportarla con `logcli` o desde Grafana (*Explore → Download*) y compararla con la BD.
- La bitácora se purga a los **180 días** ([política de retención](politicas.md#4-política-de-retención-de-datos)): con un incidente abierto, exportar sus eventos antes de ese plazo.
- Calcular el SHA-256 de cada archivo de evidencia y anotarlo en el informe (cadena de custodia).

## 6. Simulacros

Al menos **cada 3 meses**, uno por playbook crítico, rotando. Cada simulacro reproduce un ataque real contra el entorno local y se documenta como un incidente.

| Fecha | Playbook | Informe | MTTD | MTTR |
|---|---|---|---|---|
| 2026-11-28 | PB-1 Robo de sesión | [`simulacros/2026-11-28-robo-de-sesion.md`](simulacros/2026-11-28-robo-de-sesion.md) | 7 s | 3 s |
| 2026-11-28 | PB-2 Fuerza bruta distribuida (2 ejecuciones) | [`simulacros/2026-11-28-fuerza-bruta.md`](simulacros/2026-11-28-fuerza-bruta.md) | 8 s | 12 s |

Los simulacros se reproducen con `bash scripts/ir/simulacros/robo-de-sesion.sh` y `bash scripts/ir/simulacros/fuerza-bruta.sh`. Ya dejaron **4 mejoras aplicadas** (IP del atacante en el reporte, cuenta objetivo en los eventos del rate limiting, alerta de ataque distribuido, salvaguarda contra bloquear a la víctima) y una quinta que salió de la lección L2: la **contención automática** del access token en un reuso ([ADR-014](adr/014-contencion-automatica-del-reuso.md)), verificada repitiendo el simulacro.

## 7. Plantilla de informe

```markdown
# INC-AAAA-NNN · <título>
- Severidad: · Estado: abierto/cerrado · Responsable:
- Detección (fecha/hora, fuente) · Contención · Cierre · MTTD · MTTR
## Cronología (UTC)
## Análisis (qué pasó, alcance, datos afectados)
## Acciones (contención, erradicación, recuperación) con la salida de cada comando
## Evidencias (archivos y SHA-256)
## Causa raíz y lecciones aprendidas
## Acciones de mejora (responsable, fecha)
```
