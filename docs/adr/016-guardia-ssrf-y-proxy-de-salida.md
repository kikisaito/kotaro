# ADR-016 · Guardia SSRF, proxy de salida y modo laboratorio

- **Estado**: Aceptada · **Fecha**: 2026-11-28 · **Basada en**: ADR-008 de hindama
- **Controles**: OWASP API7 (SSRF), ISO 27002 8.20, 8.22

## Contexto

La plataforma envía peticiones a URLs que escribe el usuario. Sin control, sirve para atacar la red interna (la BD, los metadatos de la nube) o APIs de terceros. ZAP y Nuclei, además, abren sus propias conexiones: un cliente HTTP seguro dentro de nuestro código no los alcanza.

## Decisión

1. **Verificación de propiedad** antes de cualquier prueba: un código aleatorio por proyecto publicado en `/.well-known/kotaro-verification.txt` o en un registro DNS TXT. Se vuelve a comprobar antes de cada ejecución y se pierde al cambiar el host.
2. **Un único cliente HTTP (`safe_http`)** para todo lo que sale de la API y del worker:
   - solo el host **exacto** verificado (ni el dominio padre ni otros subdominios);
   - resuelve A y AAAA y rechaza si **cualquiera** está en rangos privados, loopback, enlace local, metadatos de nube, CGNAT, multicast, reservados o IPv4 mapeadas en IPv6;
   - **fija la conexión a la IP validada** (conservando `Host` y SNI), para que no haya una segunda resolución (DNS rebinding);
   - no sigue redirecciones solo: valida cada `Location` igual, máximo 3 saltos;
   - tiempos de espera y tamaño máximo de respuesta;
   - `User-Agent` identificable;
   - cada bloqueo queda en la bitácora.
   Una prueba de lint impide usar `httpx` o `requests` fuera de `safe_http`.
3. **Proxy de salida** para ZAP y Nuclei: viven en la red `egress`, sin otra salida que un proxy que aplica las mismas reglas que `safe_http` y solo permite el host verificado de la ejecución en curso.
4. **Modo laboratorio** (`KOTARO_LAB_MODE=1`, solo en desarrollo y en el CI): permite como destino únicamente los hosts de la lista `KOTARO_LAB_TARGETS` (por defecto, VAmPI y la API endurecida en la red Docker), sin verificación de propiedad. Cualquier otro host privado sigue bloqueado. La plataforma registra en cada proyecto si es de laboratorio, y no arranca en modo laboratorio si detecta configuración de producción.

## Consecuencias

- Ningún usuario puede usar Kotaro contra una API que no controla, ni contra nuestra propia infraestructura.
- Probar una API local sin modo laboratorio exige exponerla (por ejemplo, con un túnel) y verificarla.
- El proxy de salida es una pieza más que probar: la fase 8 incluye una prueba de que ZAP y Nuclei no pueden salir a otro host.

## Alternativas descartadas

- **Lista de dominios bloqueados**: siempre incompleta; la verificación de propiedad es una lista de permitidos.
- **Validar solo la URL**: no protege contra DNS rebinding ni contra redirecciones.
