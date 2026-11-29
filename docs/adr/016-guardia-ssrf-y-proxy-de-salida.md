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

## Implementación (fase 8)
- **Red `scannernet`** (`internal: true`): ZAP (`platform-zap`, 2.17.0 fijado por digest) y el runner de Nuclei (`platform-nuclei`, v3.11.1). Con `dns: 127.0.0.1` solo resuelven los nombres de Docker: ni internet ni resolución externa. Su única salida es `platform-proxy` (`app/security/egress_proxy.py`), que está en `scannernet` y en `platformegress`.
- **Permisos por ejecución**: el worker abre en el puerto de control (3129, con `PROXY_CONTROL_TOKEN`) un permiso para el esquema, host y puerto exactos de la URL base, con lo que le queda a la ejecución (duración, `rps`, peticiones). El escáner lo usa como credencial del proxy (`Proxy-Authorization: Basic kotaro:<token>`). Al terminar, o al cancelar, el worker lo **revoca** y el escáner se queda sin salida al instante.
- **Mismas reglas que `safe_http`**: rangos privados, metadatos, CGNAT, IPv4 mapeadas; conexión fijada a la IP validada; destinos de laboratorio solo con el modo activo. CONNECT solo si la API es https; peticiones absolutas solo si es http.
- **Límites**: conexiones totales, simultáneas (8) y por segundo, bytes y duración. Dentro de un túnel TLS el proxy no ve peticiones sueltas: ahí el ritmo lo fijan las opciones del escáner (retardo del escaneo activo de ZAP, `-rate-limit` de Nuclei). Las conexiones del escáner cuentan para el total de la ejecución.
- **Bitácora**: cada destino bloqueado queda en el permiso y el worker lo pasa a `security_events` (`destination_blocked`, `during: scanner`, con el HMAC del destino).
- **Nuclei**: el runner fija solo plantillas HTTP, sin `dos`, `fuzz`, `intrusive` ni fuerza bruta, sin interactsh (sin callbacks externos) y sin actualizaciones; las plantillas vienen de un volumen de solo lectura (`kotaro-nuclei`, el mismo de `audits/run.sh`).
- **Perfil `scanners`**: el proxy, ZAP y Nuclei no arrancan con un `docker compose up` normal (ni en el CI): ZAP pesa ~4 GB y Nuclei necesita el volumen de plantillas. `docker compose --profile scanners up -d` los levanta; sin ellos, los módulos `zap` y `nuclei` terminan su celda con error de conexión sin afectar al resto.
- **Compatibilidad con Nuclei**: tuneliza también el tráfico http (CONNECT al mismo host y puerto, que se permite: el destino es el mismo) y codifica la credencial como `http://kotaro:<token>` (se acepta igual). Con todas las conexiones simultáneas ocupadas, el proxy espera hasta 15 s antes de responder 429: un 429 inmediato hacía que Nuclei abandonara el host.
- **Probado** (en vivo, desde los contenedores): sin proxy no hay DNS ni conexión; por el proxy sin permiso, 407; con permiso solo pasa el host verificado y se rechazan otro destino de laboratorio, internet, la BD de la plataforma y los metadatos de la nube; tras revocar, 407.

## Consecuencias

- Ningún usuario puede usar Kotaro contra una API que no controla, ni contra nuestra propia infraestructura.
- Probar una API local sin modo laboratorio exige exponerla (por ejemplo, con un túnel) y verificarla.
- El proxy de salida es una pieza más que probar: la fase 8 incluye una prueba de que ZAP y Nuclei no pueden salir a otro host.

## Alternativas descartadas

- **Lista de dominios bloqueados**: siempre incompleta; la verificación de propiedad es una lista de permitidos.
- **Validar solo la URL**: no protege contra DNS rebinding ni contra redirecciones.
