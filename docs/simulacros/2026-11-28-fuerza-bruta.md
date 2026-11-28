# SIM-2026-002 · Fuerza bruta distribuida contra una cuenta

- **Tipo**: simulacro, playbook **PB-2** · **Severidad**: Alta · **Estado**: cerrado
- **Entorno**: stack local; 6 atacantes, cada uno en su propio contenedor con IP distinta, contra la cuenta bob
- **Reproducible con**: `bash scripts/ir/simulacros/fuerza-bruta.sh`
- Se ejecutó **dos veces**: la primera destapó una brecha de detección, se corrigió y la segunda lo confirmó

## Escenario

Un atacante reparte un ataque de contraseñas entre varias IPs (6 × 4 intentos) para esquivar el límite por IP.

## Primera ejecución (05:55)

| Fase | Resultado |
|---|---|
| Ataque | 6 IPs, 24 intentos. Solo **4** se evaluaron (401); el resto recibió **429**, porque el límite por username (5/min) y el bloqueo de cuenta frenaron el ataque sin importar la IP. La propia bob, con su contraseña correcta, también recibió 429 (bloqueo de cuenta: riesgo aceptado) |
| Detección (8 s) | Alertas de fuerza bruta… pero **no la de "ataque distribuido"** |
| Análisis | Solo **2 de las 6** IPs atacantes aparecían asociadas a bob |
| Contención (5 s) | Se bloquearon esas 2 IPs. **Las otras 4 quedaron sin bloquear** |

**Causa raíz (L1)**: los intentos que el rate limiting cortaba se registraban como `rate_limited` **sin la cuenta objetivo**: se guardaba `"key": "LIMITER/login-user"` y se perdía el username, que venía justo después. Los controles frenaron el ataque, pero la respuesta no veía el ataque completo.

**Corrección**: `ratelimit.breach_detail()` guarda ahora `"target": "<cuenta>"` en el evento, con 2 pruebas nuevas (`TestRateLimitEvidence`). `report.sh` usa la cuenta objetivo en la regla de ataque distribuido y en una sección nueva, "Cuentas más atacadas".

## Segunda ejecución, con la corrección (05:57)

| Hora (UTC) | Fase | Resultado |
|---|---|---|
| 05:57:54 | Ataque | 6 IPs, 24 intentos: 5 evaluados (401), el resto 429. bob, con su contraseña correcta → 429 |
| 05:58:02 | Detección (**MTTD 8 s**) | `[ALTA] Ataque distribuido: 7 IPs contra la cuenta bob`, `[ALTA] Fuerza bruta desde 172.21.0.3`, `[MEDIA] Rate limiting activado 52 veces`. "Cuentas más atacadas": bob, 30 intentos, 7 IPs |
| 05:58:04 | Análisis | **0 logins exitosos en la cuenta de bob**: no hace falta PB-1. 5 IPs sin historial legítimo → a bloquear. 2 IPs con accesos legítimos recientes → **a revisión manual** (172.21.0.1 es la red de la propia víctima; 172.21.0.3 es una IP de contenedor reutilizada que antes usó Newman) |
| 05:58:14 | Contención (**MTTR 12 s**) | `block-ip.sh` sobre las 5 IPs |
| 05:58:15 | Verificación | IP bloqueada → **403**. Usuario legítimo (alice) desde otra red → **200** |
| — | Cierre | Bloqueos retirados (`block-ip.sh --remove`), bob desbloqueado |

## Lecciones aprendidas

| # | Lección | Acción | Estado |
|---|---|---|---|
| L1 | El evento `rate_limited` no decía qué cuenta se atacaba: un ataque distribuido frenado por el límite por username quedaba **invisible** para la respuesta | `target` en el evento; regla y sección nuevas en `report.sh`; 2 pruebas | ✅ Hecho y verificado en la 2ª ejecución |
| L2 | **"Bloquear todas las IPs que atacaron la cuenta" bloquea también a la víctima**: su intento legítimo durante el bloqueo también queda registrado contra su cuenta | Salvaguarda en el playbook: las IPs con accesos legítimos recientes van a revisión manual, no a bloqueo automático | ✅ En PB-2 |
| L3 | Las IPs se comparten y se reutilizan (aquí, contenedores; en la vida real, NAT corporativo o redes móviles): una misma IP puede tener historial legítimo y ataques | Igual que L2. Bloquear por red (`/24`) solo tras revisar | ✅ En PB-2 |
| L4 | El bloqueo por cuenta también deja fuera al dueño mientras dura (1, 5 o 15 min) | Ya documentado como riesgo aceptado; la mitigación definitiva (MFA o CAPTCHA tras varios fallos) es trabajo futuro | Aceptado |
