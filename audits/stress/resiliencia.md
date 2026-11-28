# Resiliencia ante fallos de infraestructura

Generado con `bash audits/resilience.sh` el 2026-11-28T01:49:47Z, a través de Nginx.

| Escenario | Petición | Resultado (código, segundos, cuerpo) | Esperado |
|---|---|---|---|
| Normal | GET /health/ready | 200 0.015160 {"status":"ready"} | 200 |
| BD caída | GET /health | 200 0.014772 {"status":"ok"} | 200 (la API vive) |
| BD caída | GET /health/ready | 503 0.015156 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"12cf1e0de4dbf75806 | 503 rápido, sin detalles |
| BD caída | GET /books/v1 (con token) | 503 0.018020 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"41d9f16876c33725d9 | 503 rápido, sin detalles |
| BD caída | POST /users/v1/login | 503 0.016550 {"error":"Servicio no disponible, intenta m\u00e1s tarde","request_id":"1d0d3f4a91f3c3fb4c | 503, sin detalles |
| BD de vuelta | GET /health/ready | 200 0.038979 {"status":"ready"} | 200 sin reiniciar la API |
| BD de vuelta | GET /books/v1 (con token) | 200 0.047288 {"Books":[{"book_title":"libro-admin-1","user":"admin"},{"book_title":"libro-admin-2","use | 200 |
| API caída | GET /health | 502 5.016541 {"error":"Servicio no disponible","request_id":"ab740f91b8d58c35b4fc3dbf85d45a68"} | 502 JSON de Nginx |
| API de vuelta | GET /health/ready | 200 0.042364 {"status":"ready"} | 200 |
| Reinicio con tráfico | 120 × GET /health (10/s) | 118×200 2×502  | Ventana de 502 = tiempo de arranque; sin réplicas no es cero |
