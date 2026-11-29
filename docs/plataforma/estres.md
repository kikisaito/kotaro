# Estrés y escenarios inesperados de la plataforma (fases 7 a 12)

Fecha: 2026-11-29 · Dos rondas: lo integrado hoy (fases 7 a 12) y, después, cada módulo de la plataforma. Once fallos encontrados y corregidos.
Las pruebas automáticas están en `plataforma/tests/test_stress.py` (y en `test_findings.py`,
`test_scanners.py` y `test_runs.py`); las de carga en vivo se describen abajo.

## Resumen

| # | Escenario | Antes | Ahora |
|---|---|---|---|
| 1 | Una API auditada responde JSON anidado 100 000 niveles | `RecursionError` en los módulos: **fallaba toda la ejecución** | Se trata como «no es JSON»; la celda sigue |
| 2 | Un módulo lanza una excepción inesperada ante una respuesta rara | Fallaba toda la ejecución | Esa celda queda `error` («error interno del módulo») y el resto sigue; queda en el log |
| 3 | Subir un contrato anidado sin fin (JSON o YAML) | **500** (el límite de profundidad se comprobaba después de leerlo) | `422 invalid_contract` (`too_deep`) |
| 4 | Una API (o un proxy delante) que responde 200 con la misma página a **cualquier** ruta | **Falsos positivos críticos**: «sin autenticación», BOLA y BFLA | Cada módulo compara con una petición de control a un recurso inexistente; si la respuesta es la misma, la celda queda `skipped` con el motivo |
| 5 | Slowloris contra el proxy de salida (cabeceras de a un byte) | Retenía un hilo sin límite (el tiempo era por `recv`) | 10 s en total para las cabeceras: `408` y se cierra |
| 6 | 12 conexiones SSE abiertas a la vez | **La API entera caía**: el pool de conexiones a la BD (5 + 5) se agotaba y `/me`, el registro y todo lo demás daban 500 a los 30 s | Máximo 2 streams por usuario y 4 en total (`429 too_many_streams` + `Retry-After`); el stream suelta la sesión de la petición y usa una sesión corta por consulta. Con 12 abiertos: 2 entran, 10 reciben 429, `/me` responde al instante y 0 errores de pool |

## Lo que resistió sin cambios

| Escenario | Resultado |
|---|---|
| Cuerpos hostiles: bytes que no son UTF-8, tipos inesperados, una lista de 30 000 objetos, vacío, HTML | Ninguna excepción escapa de una celda |
| Cabeceras hostiles: `Server` de 10 KB, `Location` hacia otro host y de 5 KB, bytes de control | Ídem; lo creado se anota truncado y se borra por el host verificado |
| Login que devuelve el token como número, lista o un JWT roto | Ídem |
| 100 conexiones simultáneas al proxy con un permiso | ≥ 90 % atendidas (la cola de 15 s absorbe la ráfaga), el resto 429; ningún contador queda tomado; < 30 s |
| Peticiones basura al proxy (sin línea, ñ, sin «:», 20 KB de cabecera, CONNECT sin puerto) | Siempre una respuesta 4xx o el cierre, y el proxy sigue atendiendo |
| Destino caído detrás del proxy | 502 y el cupo se devuelve |
| ZAP no responde | La celda falla, pero el candado de ZAP y el permiso del proxy se sueltan |
| 1 000 detecciones distintas en una celda (un escaneo grande) | Se registran y la siguiente ejecución las resuelve todas en 2,4 s |
| Reporte de 3 000 hallazgos con títulos hostiles (`=HYPERLINK`, `<img onerror>`, bytes nulos) | HTML y Excel en < 10 s, escapados, sin fórmulas |
| Paquete con nombres de proyecto raros (vacío, emoji, RTL, 5 000 caracteres, `;{}$`) | El nombre solo vive en comentarios; un único bloque `server` |
| El worker muere a mitad de una ejecución | La reconciliación la cierra como `failed / worker_lost` (~55 s); ningún hallazgo se resuelve por ella; la siguiente ejecución completa |
| Carga: 32 hilos durante 30 s contra la API (dentro de la red, sin el gateway): listas, hallazgos, matriz, reportes JSON/HTML/Excel, exportación y paquetes | 6 883 peticiones (229/s), **0 errores 5xx**, 0 errores de pool; p95 de las 200: 226 ms. El resto, 429 del límite por usuario de la propia API (es lo esperado) |
| Validación contra el laboratorio después de los cambios | Igual: 92,9 % de detección, 0 críticos o altos en la endurecida, dos ejecuciones idénticas |

## Segunda ronda: módulo por módulo (`tests/test_stress_modules.py`)

Concurrencia, entradas hostiles y casos límite en cada módulo de la plataforma. Cinco fallos nuevos, corregidos:

| # | Módulo | Escenario | Antes | Ahora |
|---|---|---|---|---|
| 7 | Proyectos | URL base con un host de más de 253 caracteres | **500** (pasaba la app y lo rechazaba el `CHECK` de la BD) | `422` en `safe_http.authority_of`: nombre DNS válido (≤ 253, etiquetas de 1 a 63) |
| 8 | Verificación | El archivo de verificación guardado con BOM (el Bloc de notas de Windows lo pone) | `content_mismatch`: un dueño legítimo no podía verificar | Se ignora el BOM |
| 9 | `safe_http` | Un servidor que manda un byte cada medio segundo | Retenía al motor ~50 s por petición (el timeout era por lectura) | Tiempo total de 30 s por respuesta (`timeout`) |
| 10 | Hallazgos | Diez «aceptar» simultáneos del mismo hallazgo | **Cuatro ganadores** y cuatro eventos | `UPDATE` condicional atómico: uno gana, el resto `409 invalid_transition` |
| 11 | ZAP y Nuclei | Una alerta malformada (URL que no es texto, campos nulos) | Se perdían **todos** los resultados del escaneo | Se descarta esa alerta; el resto se normaliza (10 000 alertas en < 10 s) |
| — | Runner de Nuclei | `target` con espacios (`http://x -t /etc`) | Se aceptaba (sin shell, así que inofensivo) | Rechazado: una URL, no argumentos |

Resistieron sin cambios:

| Módulo | Escenarios |
|---|---|
| Cuentas | JSON anidado 8 000 niveles en el body (400), cuerpos raros (lista, null, NoSQL, NUL, BOM, claves duplicadas), cuerpo de 20 KB (413), usuarios hostiles (1 000 caracteres, RTL, NUL, `<script>`, ancho completo), 12 registros simultáneos del mismo usuario (uno gana), 10 refrescos simultáneos del mismo token (como mucho uno gana), 20 intentos de fuerza bruta en paralelo (bloqueo; ni la contraseña correcta entra después), código TOTP repetido (rechazado), baja de la cuenta con peticiones en curso (sin 500; después 401) |
| Proyectos | 23 URLs hostiles (IP decimal, octal, hexadecimal, `127.1`, IPv6 local y mapeada, `localhost.`, metadatos, CGNAT, `gopher:`, `file:`, `javascript:`, CRLF…), 15 altas simultáneas |
| Verificación | Archivo de 5 MB, HTML, redirección a los metadatos de la nube (bloqueada), servidor lento (timeout); TXT de 10 KB × 50, vacíos o con NUL |
| Contratos | Alias YAML, etiqueta `!!python/object`, `$ref` externo (se acepta con aviso y nunca se sigue), `$ref` circular, vacío, versión inexistente, no UTF-8, lista; más de 5 MB; 2 000 operaciones (el máximo, en < 60 s) y 2 002 (422); 8 subidas simultáneas (versiones sin repetir y una sola operación estable) |
| Identidades | 10 recursos iguales a la vez (uno gana), 10 identidades con el mismo nombre (una gana), credenciales hostiles |
| Ejecuciones | 15 altas simultáneas (una gana), 10 cancelaciones a la vez, 8 workers reclamando la misma (uno la toma) |
| `safe_http` | Redirecciones en bucle, cuerpo infinito (se corta), respuesta cortada, basura que no es HTTP, 500 cabeceras |
| Reportes | 8 paquetes generados a la vez (mismo sha256) |
| Administración | Bitácora con 20 000 eventos (10 páginas en < 10 s) y parámetros extremos |

## Cómo repetir las pruebas en vivo

Con el laboratorio y la plataforma en modo laboratorio levantados:

- **SSE**: abrir 12 streams del mismo usuario a una ejecución en cola (con el worker detenido) y medir `GET /me`.
- **Carga**: crear una ejecución terminada y lanzar 32 hilos desde un contenedor en la red `kotaro_platformnet` contra `http://platform-api:8000` durante 30 s.
- **Worker**: lanzar una ejecución lenta (`rps: 1`), `docker compose kill platform-worker` a los 3 s y volver a levantarlo.

## Límites que quedan

- La API corre en un solo proceso de Gunicorn con 8 hilos (el limitador en memoria lo exige). Para más usuarios simultáneos hace falta Redis para el limitador y más procesos.
- La comparación de control usa el cuerpo exacto: una API que devuelve el mismo objeto para cualquier id (por ejemplo, siempre el primero) queda `skipped` en BOLA, no en `fail`. Es preferible a un falso positivo crítico, pero hay que revisarlo a mano.
