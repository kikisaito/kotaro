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

## Consecuencias

- La responsabilidad de desplegar es del usuario; Kotaro no opera infraestructura de terceros.
- Se puede comprobar el efecto: una nueva ejecución con el paquete desplegado debe cerrar los hallazgos de gateway. Es el criterio de aceptación de la fase 10, probado con VAmPI.
- Lo que el gateway no puede arreglar queda explícito, para que nadie crea que el paquete basta.

## Alternativas descartadas

- **Proxy en vivo**: multi-tenant, certificados de terceros, disponibilidad y responsabilidad sobre tráfico ajeno.
- **Solo texto**: deja al usuario solo con la parte más fácil de automatizar.
