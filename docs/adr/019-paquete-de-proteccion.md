# ADR-019 · Paquete de protección: recomendaciones, no modificaciones

- **Estado**: Aceptada · **Fecha**: 2026-11-28
- **Controles**: ISO 27002 8.9 (configuración), 8.20, 8.16

## Contexto

Después de auditar, el usuario necesita saber cómo corregir. Parte de los hallazgos se mitiga en el gateway (cabeceras, TLS, límites, tamaño de cuerpo, errores verbosos); otros solo se arreglan en el código de su API (BOLA, BFLA, mass assignment). Kotaro ya tiene un gateway y un SIEM endurecidos y probados.

## Decisión

- Kotaro **nunca modifica** la API del usuario ni intermedia su tráfico. Entrega recomendaciones y un paquete que el usuario revisa y despliega.
- **Cada tipo de hallazgo** del catálogo trae su recomendación concreta: qué está mal, por qué importa, cómo corregirlo y, para las fallas de código, el patrón de corrección (con los ADRs de Kotaro como ejemplo).
- **El paquete de protección** es un `.zip` generado a partir de una ejecución completada:
  - `nginx.conf` derivado del de Kotaro, con el destino de la API del usuario, sus rutas de login con límites propios y solo las mitigaciones que corresponden a sus hallazgos;
  - `docker-compose.yml` con el gateway y el SIEM (Vector, Loki, Alertmanager), y sus reglas de alerta para el gateway;
  - `LEEME.md` con qué cubre, qué **no** cubre (las fallas de código) y cómo desplegarlo y probarlo.
- El paquete se genera con plantillas, nunca con texto del usuario interpolado sin validar: los valores (host, rutas) se validan con las mismas reglas que el proyecto.
- Se guarda su `sha256` y la ejecución de la que salió, para saber qué versión tiene cada usuario.

## Implementación (fase 10)
- `app/protection.py`: plantillas en código, con el destino validado otra vez (host, puerto, ruta) y las rutas de login con una expresión estricta; el nombre del proyecto solo aparece en comentarios, saneado. El `.zip` es determinista.
- Nueve mitigaciones del catálogo: `security_headers`, `hsts` (también al activar `tls_only`), `tls_only`, `hide_server_info`, `cors_restrict`, `generic_errors`, `body_size_limit`, `rate_limit_global` (10 r/s, ráfaga 10) y `rate_limit_route` (login: 30/min, ráfaga 5).
- **Probado**: el paquete generado para VAmPI pasa `nginx -t`; desplegado delante de VAmPI y con el mismo proyecto apuntando a él, la ejecución siguiente deja `resolved` los 8 hallazgos de gateway y `persistent` el de código (secreto JWT débil).
- La prueba encontró dos fallos del motor, corregidos: el login con fallos se detenía en el primer 200 (VAmPI responde 200 a un login fallido) y la ráfaga en serie no superaba ~10 r/s por la latencia (ahora va en paralelo, sin pasar del `rps` de la ejecución). Además, `resource_consumption` corre al final: agotar el límite de login de la API antes de tiempo dejaba sin sesión a las identidades.

## Consecuencias

- La responsabilidad de desplegar es del usuario; Kotaro no opera infraestructura de terceros.
- Se puede comprobar el efecto: una nueva ejecución con el paquete desplegado debe cerrar los hallazgos de gateway. Es el criterio de aceptación de la fase 10, probado con VAmPI.
- Lo que el gateway no puede arreglar queda explícito, para que nadie crea que el paquete basta.

## Alternativas descartadas

- **Proxy en vivo**: multi-tenant, certificados de terceros, disponibilidad y responsabilidad sobre tráfico ajeno.
- **Solo texto**: deja al usuario solo con la parte más fácil de automatizar.
