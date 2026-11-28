# Resiliencia ante fallos de infraestructura

Generado con `bash audits/resilience.sh` el 2026-11-28T04:57:25Z, a través de Nginx.

| Escenario | Petición | Resultado (código, segundos, cuerpo) | Esperado |
|---|---|---|---|
| Normal | GET /health/ready | 200 0.023105 {"status":"ready"} | 200 |
| BD caída | GET /health | 200 0.073282 {"status":"ok"} | 200 (la API vive) |
| BD caída | GET /health/ready | 503 0.028730 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"dd79e333e457703564 | 503 rápido, sin detalles |
| BD caída | GET /books/v1 (con token) | 503 0.017855 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"3d29628faa6b9e4c17 | 503 rápido, sin detalles |
| BD caída | POST /users/v1/login | 503 0.031491 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"3b8998cbb5418d0133 | 503, sin detalles |
| BD de vuelta | GET /health/ready | 200 0.048522 {"status":"ready"} | 200 sin reiniciar la API |
| BD de vuelta | GET /books/v1 (con token) | 200 0.056847 {"Books":[{"book_title":"libro-admin-1","user":"admin"},{"book_title":"libro-admin-2","use | 200 |
| API caída | GET /health | 502 5.022317 {"error":"Servicio no disponible","request_id":"dd78b09e73cd071c061e6a361b75c1fb"} | 502 JSON de Nginx |
| API de vuelta | GET /health/ready | 200 0.032698 {"status":"ready"} | 200 |
| Reinicio con tráfico | 120 × GET /health (10/s) | 119×200 1×502  | Ventana de 502 = tiempo de arranque; sin réplicas no es cero |
