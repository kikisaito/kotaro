# Estrés y escenarios inesperados de la plataforma (fases 7 a 12)

Fecha: 2026-11-29 · Qué se probó de lo integrado hoy, qué falló y cómo se corrigió.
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

## Cómo repetir las pruebas en vivo

Con el laboratorio y la plataforma en modo laboratorio levantados:

- **SSE**: abrir 12 streams del mismo usuario a una ejecución en cola (con el worker detenido) y medir `GET /me`.
- **Carga**: crear una ejecución terminada y lanzar 32 hilos desde un contenedor en la red `kotaro_platformnet` contra `http://platform-api:8000` durante 30 s.
- **Worker**: lanzar una ejecución lenta (`rps: 1`), `docker compose kill platform-worker` a los 3 s y volver a levantarlo.

## Límites que quedan

- La API corre en un solo proceso de Gunicorn con 8 hilos (el limitador en memoria lo exige). Para más usuarios simultáneos hace falta Redis para el limitador y más procesos.
- La comparación de control usa el cuerpo exacto: una API que devuelve el mismo objeto para cualquier id (por ejemplo, siempre el primero) queda `skipped` en BOLA, no en `fail`. Es preferible a un falso positivo crítico, pero hay que revisarlo a mano.
