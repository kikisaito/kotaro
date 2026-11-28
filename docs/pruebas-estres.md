# Pruebas de estrés y escenarios no esperados

Pruebas de la versión endurecida bajo carga, bajo ataque de volumen, ante entradas absurdas, ante peticiones simultáneas y ante caídas de infraestructura.

**Propiedad que se verifica en todas**: la API **nunca responde 5xx** por culpa de la entrada o de la carga, y nunca deja la BD en un estado inconsistente. Un error interno bajo presión suele filtrar información o dejar operaciones a medias; lo correcto es degradar con 429, 503 o latencia.

| Marco | Controles que cubre este documento |
|---|---|
| OWASP API Security Top 10 (2023) | API4 consumo de recursos, API8 configuración y manejo de errores, API2 (carreras en tokens) |
| OWASP ASVS 4.0 | V5 validación de entrada, V7 manejo de errores, V11 lógica de negocio (concurrencia), V13 API |
| ISO/IEC 27002:2022 | 8.6 gestión de capacidad, 8.14 redundancia, 8.16 monitoreo, 8.28 codificación segura, 8.29 pruebas de seguridad |

Entorno: Docker Desktop en Windows, un solo worker de Gunicorn con 8 hilos (necesario para que el rate limiting en memoria sea consistente). **Las cifras de capacidad son de esta máquina** y sirven para comparar módulos entre sí y detectar cuellos de botella, no como capacidad de producción.

## 1. Capacidad por módulo

`bash audits/stress.sh capacidad`, con [`tests/k6/stress.js`](../tests/k6/stress.js) contra la API directa y el rate limiting relajado (para medir la aplicación, no los límites). Resultados en [`audits/stress/capacidad/`](../audits/stress/capacidad/).

Perfil **stress**: rampa de 10 a 200 peticiones/s en 2 minutos, para encontrar el punto de quiebre.

| Módulo | Peticiones | Atendidas/s (media) | 5xx | Conexiones caídas | p50 / p95 (ms) | Iteraciones no lanzadas* |
|---|---|---|---|---|---|---|
| `health` | 13 709 | 111,6 | **0** | 0 | 1 / 2 | 0 |
| `users` (listado y detalle) | 17 054 | 136,1 | **0** | 0 | 839 / 2 912 | 5 152 |
| `books` (listado, lectura y alta) | 17 388 | 137,9 | **0** | 0 | 1 988 / 2 477 | 5 399 |
| `refresh` (rotación de tokens) | 10 309 | 82,6 | **0** | 0 | 12 / 6 639 | 3 800 |
| `mixed` (uso realista) | 16 039 | 127,9 | **0** | 0 | 1 117 / 2 454 | 3 965 |
| `login` (argon2id) | 3 388 | 24,4 | **0** | 0 | 14 612 / 16 579 | 10 321 |
| `register` (argon2id) | 2 980 | 20,9 | **0** | 0 | 17 086 / 20 523 | 10 730 |

\* k6 no pudo lanzar esas iteraciones porque la API ya estaba saturada: la carga ofrecida superó la capacidad.

Pico (**spike**: de 5 a 250 peticiones/s de golpe) y carga **sostenida** (**soak**: 30 peticiones/s durante 3 minutos):

| Módulo · perfil | Peticiones | 5xx | p50 / p95 (ms) | Lectura |
|---|---|---|---|---|
| `login` · spike | 1 302 | **0** | 15 097 / 20 800 | Se satura, pero no falla |
| `mixed` · spike | 4 307 | **0** | 3 145 / 3 811 | Absorbe el pico con latencia y se recupera |
| `mixed` · soak | 8 971 | **0** | 5 / 12 | Estable: sin degradación ni fugas en 3 minutos |

**En total, unas 95 000 peticiones con 0 errores 5xx y 0 conexiones caídas.**

### Hallazgos de capacidad

| # | Hallazgo | Riesgo | Mitigación actual | Recomendación |
|---|---|---|---|---|
| C1 | **El login y el registro se saturan en ~20–24 peticiones/s**: argon2id es deliberadamente costoso (≈ 40 ms de CPU por intento). Saturados, la latencia llega a 15–20 s y se acerca al `timeout` de 30 s de Gunicorn. | API4: un ataque distribuido (muchas IPs) contra el login degrada el servicio para todos | Rate limiting por IP y por username (5/min) y por IP en Nginx (30/min con ráfaga de 10): una sola IP no llega a saturar (ver sección 2) | Más CPU o workers (con Redis para el rate limiting), una cola o semáforo con tamaño fijo para argon2, y un límite global de logins por segundo en Nginx |
| C2 | Con un solo worker, los endpoints de lectura topan en ~135 peticiones/s y la p95 sube a ~2,5 s al saturarse | Disponibilidad | — | Varios workers o réplicas detrás de Nginx; requiere mover el rate limiting a Redis |
| C3 | La rotación de refresh tokens es rápida en mediana (12 ms) pero su p95 llega a 6,6 s bajo saturación: hace `SELECT … FOR UPDATE` y compite con el resto del tráfico | Ninguno de seguridad: nunca se emitieron dos sesiones (ver sección 3) | — | Igual que C2 |

## 2. Protección ante un ataque de volumen

`bash audits/stress.sh proteccion`: picos de 250 peticiones/s **desde una sola IP**, a través de Nginx y con los límites de producción. Resultados en [`audits/stress/proteccion/`](../audits/stress/proteccion/).

| Ataque (250 peticiones/s desde una IP) | Peticiones | Atendidas (2xx) | Frenadas (429) | 5xx | p95 de las atendidas |
|---|---|---|---|---|---|
| Inundación de `/health` | 5 178 | 419 | 4 756 | **0** | 3 ms |
| Inundación del login | 5 178 | 4 | 5 171 | **0** | 64 ms |
| Inundación con uso realista (`mixed`) | 8 545 | 428 | 8 114 | **0** | 8 ms |

**Lectura**: frente a una sola IP agresiva, Nginx y la app frenan con 429 casi todo el tráfico. Lo que sí pasa se atiende rápido: una p95 de 3–64 ms, contra los 15–20 s del login sin protección de la sección 1. Es decir, **el atacante no logra saturar la API**: el login, que es el módulo más costoso, solo llegó a evaluar 4 intentos.

En la primera corrida apareció **1 respuesta 502 entre 5 178** (`upstream prematurely closed connection`). Era una carrera de keepalive: Gunicorn cerraba las conexiones inactivas a los 5 s y Nginx las reutilizaba hasta 60 s, así que a veces enviaba una petición por una conexión que el backend acababa de cerrar. Ahora Gunicorn mantiene 75 s y Nginx 60 s ([`gunicorn.conf.py`](../hardened/gunicorn.conf.py), [`nginx.conf`](../nginx/nginx.conf)). La corrida repetida dio 0 errores 5xx en 18 901 peticiones.

Límite de esta prueba: es una sola IP. Un ataque distribuido no lo frena el límite por IP, sino el límite por username y el bloqueo de cuenta en el login, y en el resto de la API solo la capacidad (hallazgo C1).

## 3. Escenarios no esperados

Pruebas de pytest contra PostgreSQL real, en [`hardened/tests/test_unexpected.py`](../hardened/tests/test_unexpected.py) (forman parte de la suite y del CI).

### 3.1 Entradas inesperadas

| Entrada | Resultado | Antes de esta ronda |
|---|---|---|
| Carácter NUL (`\u0000`) en el título o el secreto de un libro, en el username del login, en la contraseña nueva o en la ruta | 422 / 404 | **500** en cuatro lugares (PostgreSQL no admite NUL en texto) |
| JSON con 3 000–5 000 niveles de anidamiento | 422 | — |
| Body `null`, número, string, arreglo o booleano | 400 / 422 | — |
| `NaN` / `Infinity` | 422 | — |
| Bytes UTF-8 inválidos | 400 | — |
| Claves duplicadas con un campo extra (`"admin": true`) | 422 (gana la última clave, pero el campo extra se rechaza) | — |
| Paginación absurda (`page` de 400 dígitos, negativa, decimal, `1e3`, NUL) | 422 | — |
| Token Bearer de 7 KB | 401 | — |
| Cabecera de 9 KB o 60 cabeceras | 431 (Gunicorn) | — |
| Título con emoji, texto RTL y acentos | Se guarda y se recupera idéntico | — |
| Username de ancho completo (`ａｌｉｃｅ`), que podría suplantar a `alice` | 422 | — |
| Path traversal en el título (`..%2f..%2fetc%2fpasswd`) | 404 | — |

**Corrección** (dos capas): la validación rechaza NUL en cualquier campo de texto, y como red de seguridad, un `DataError` de la BD responde 400 genérico en lugar de 500 ([`schemas.py`](../hardened/app/schemas.py), [`errors.py`](../hardened/app/errors.py)).

### 3.2 Carreras de concurrencia

Peticiones lanzadas a la vez con una barrera de hilos:

| Escenario | Garantía verificada | Quién la da |
|---|---|---|
| 12 refresh simultáneos con el **mismo** token | Como máximo 1 éxito; si hubo carrera, toda la familia queda revocada | `SELECT … FOR UPDATE` en `rotate_refresh_token()` + índice "un token vivo por familia" |
| 12 registros simultáneos del mismo username (con mayúsculas distintas) | Exactamente 1 cuenta; el resto, 409 | `UNIQUE` sobre `citext` |
| 12 altas simultáneas del mismo título por el mismo usuario | Exactamente 1 libro | `UNIQUE (owner_id, title)` |
| 10 fallos de login simultáneos | El contador llega exactamente a 10 (sin actualizaciones perdidas) y la cuenta se bloquea | `UPDATE` atómico en `register_login_failure()` |
| Los dos únicos admins se borran mutuamente a la vez | Siempre queda al menos un admin | Advisory lock en el trigger del último admin |
| 6 cambios de contraseña simultáneos | Queda exactamente una contraseña nueva válida; la original deja de servir | Transacciones + trigger de revocación |

## 4. Resiliencia ante fallos de infraestructura

`bash audits/resilience.sh`, a través de Nginx; resultado en [`audits/stress/resiliencia.md`](../audits/stress/resiliencia.md).

| Escenario | Resultado | Esperado |
|---|---|---|
| BD caída: `/health` | 200 | La API sigue viva |
| BD caída: `/health/ready`, `/books/v1`, login | **503 en ~15 ms**, sin detalles, con `Retry-After` | No colgarse ni dar 500 |
| BD de vuelta | 200 **sin reiniciar la API** (`pool_pre_ping`) | Recuperación automática |
| API caída | 502 en JSON (de Nginx) | Error controlado |
| Reinicio de la API con 10 peticiones/s | 118 × 200 y 2 × 502 | Sin réplicas, la ventana de arranque no es cero |

**Mejoras hechas en esta ronda**: antes, con la BD caída, la API respondía 500 y `/health` seguía en "ok". Ahora:
- Un `OperationalError` responde **503** con `Retry-After`.
- Hay una sonda de disponibilidad, `/health/ready`, que sí comprueba la BD; `/health` queda como sonda de vida.

## 5. Fallos encontrados y corregidos

| # | Fallo | Encontrado con | Corrección | Prueba de regresión |
|---|---|---|---|---|
| E1 | Un carácter NUL en el body o en la ruta daba **500** en cuatro endpoints | Sondeo de entradas inesperadas | Validador global en Pydantic + 404 en la ruta + `DataError` → 400 | `TestNulBytes` (5 pruebas) |
| E2 | Con la BD caída, la API respondía 500 y la sonda de salud decía "ok" | Escenario de fallo de BD | `OperationalError` → 503 con `Retry-After`; `/health/ready` | `TestInfrastructureFailures` (3 pruebas) + `audits/resilience.sh` |
| E3 | **1 de cada ~5 000** peticiones a través de Nginx recibía 502 (`upstream prematurely closed connection`) | Prueba de estrés en modo protección | El keepalive de Gunicorn (antes 5 s) ahora es mayor que el de Nginx hacia el upstream (60 s) | Modo protección sin 5xx (sección 2) |

## 6. Cómo reproducir

```bash
bash audits/stress.sh capacidad        # ~25 min; deja la API con los límites por defecto
bash audits/stress.sh proteccion       # ~4 min
bash audits/resilience.sh              # ~1 min; apaga y enciende la BD y la API
docker compose --profile test run --rm --build tests   # incluye test_unexpected.py
```
