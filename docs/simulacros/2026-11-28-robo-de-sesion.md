# SIM-2026-001 · Robo de sesión (refresh token robado)

- **Tipo**: simulacro, playbook **PB-1** · **Severidad**: Crítica · **Estado**: cerrado
- **Entorno**: stack local (Nginx + API + BD), atacante en otro contenedor con IP propia
- **Reproducible con**: `bash scripts/ir/simulacros/robo-de-sesion.sh`
- **MTTD**: 7 s desde el ataque · **MTTR** (contención): 3 s desde la detección

## Escenario

Un atacante obtiene el refresh token de alice (por ejemplo, de un equipo infectado) y lo usa **antes** que ella. Es el peor caso: el atacante recibe una sesión válida.

| Actor | IP |
|---|---|
| Víctima (alice) | 172.21.0.1 (su equipo, a través del puerto publicado) |
| Atacante | 172.21.0.3 (contenedor en la red de Nginx) |

## Cronología (UTC)

| Hora | Fase | Qué pasó |
|---|---|---|
| 05:54:01 | — | alice inicia sesión |
| 05:54:03 | Ataque | El atacante usa el refresh token robado: **obtiene un par nuevo de tokens** |
| 05:54:04 | Ataque | El atacante lee el libro de alice: **200** |
| 05:54:04 | Detección automática | La app de alice refresca con el token robado (ya usado): **401**. El sistema detecta el reuso y **revoca toda la familia** (evento `token_reuse`) |
| 05:54:06 | — | El refresh token del atacante ya no sirve: 401 |
| 05:54:07 | **Brecha** | Pero el **access token** del atacante sigue vivo: **200** (dura hasta 15 min) |
| 05:54:11 | Detección | `report.sh` → `[CRÍTICA] Reuso de refresh token`, código 2 |
| 05:54:11 | Contención | `revoke-user.sh alice 60`: 2 refresh tokens revocados, access tokens invalidados, cuenta bloqueada 60 min · `block-ip.sh 172.21.0.3` |
| 05:54:15 | Verificación | Token robado desde la IP del atacante → **403** (Nginx) · el mismo token desde otra IP → **401** (invalidado) · access token viejo de alice → **401** · login de alice durante el bloqueo → **429** |
| 05:55:19 | Cierre | Bloqueo de IP retirado, cuenta de alice desbloqueada, login → 200 |

## Lecciones aprendidas

| # | Lección | Acción | Estado |
|---|---|---|---|
| L1 | **El reporte señalaba a la víctima, no al atacante.** El evento `token_reuse` guarda la IP de quien presentó el token ya usado, que es la víctima. Bloquear esa IP habría dejado fuera a la víctima y dentro al atacante | `report.sh` muestra ahora también `otras_ips_de_la_sesion` (las IPs de toda la familia de tokens): ahí aparece el atacante | ✅ Hecho |
| L2 | **La revocación automática no corta el access token del atacante**: siguió funcionando hasta que se ejecutó `revoke-user.sh` (en este simulacro, 7 s; sin respuesta humana, hasta 15 min) | Contención automática: al detectar un reuso, invalidar también los access tokens del usuario (por ejemplo, actualizar una marca "sesiones válidas desde" que `require_auth` ya sabe comprobar) | Pendiente (mejora propuesta) |
| L3 | `revoke-user.sh` mezclaba en su salida los mensajes de `psql` | Salida silenciosa (`psql -q`) | ✅ Hecho |

## Evidencias

- Eventos en `kotaro.security_events`: `token_reuse` (05:54:05, familia `b7e8e921-…`) y `tokens_revoked` con motivo `incident_response`.
- Logs de Nginx con las peticiones del atacante (`remote_addr` 172.21.0.3) y sus `request_id`.
