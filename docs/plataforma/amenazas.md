# Modelo de amenazas de la plataforma (STRIDE)

Complementa al [modelo del laboratorio](../amenazas.md): aquí la aplicación protegida es la **plataforma de auditoría**, que guarda credenciales de APIs ajenas y envía tráfico de ataque controlado. Cada amenaza indica la fase del [plan](../../PLAN-plataforma.md) que la cierra; **"Fase 0"** significa que ya está implementado.

## 1. Sistema y fronteras de confianza

```mermaid
flowchart LR
    U[Usuario<br/>no confiable] -- HTTPS --> G[Gateway :9443]
    subgraph host [Servidor de Kotaro]
      G --> A[API de la plataforma<br/>platform_app]
      A --> D[(platform-db)]
      W[Worker del motor<br/>platform_worker] --> D
      W --> S[safe_http]
      Z[ZAP · Nuclei] --> P[Proxy de salida]
    end
    S -- solo host verificado --> T[API del usuario<br/>no confiable]
    P -- solo host verificado --> T
    T -. respuestas hostiles .-> W
```

| # | Frontera | Qué cruza | Supuesto |
|---|---|---|---|
| P1 | Internet → gateway | Peticiones de usuarios | Todo es hostil |
| P2 | API → BD | SQL como `platform_app` | La API puede tener un bug: la BD aísla por dueño (RLS) y no da DDL |
| P3 | Worker → API del usuario | Tráfico de prueba | Solo al host verificado; nunca a la red interna |
| P4 | API del usuario → worker | **Respuestas** | Hostiles: pueden ser enormes, lentas, redirigir a la red interna o traer contenido malicioso |
| P5 | Usuario → plataforma | Contratos OpenAPI, credenciales de prueba | Pueden ser maliciosos (bombas YAML, `$ref` externos, inyección en plantillas) |

**Activos nuevos**: las credenciales de las identidades de prueba (de APIs ajenas), los contratos y la evidencia de los hallazgos (muestran cómo atacar la API de un usuario), y la reputación de la plataforma (que no se use para atacar a terceros).

## 2. Amenazas

| STRIDE | Amenaza | Control | Fase |
|---|---|---|---|
| S | Un usuario registra una API **que no es suya** para atacarla | Verificación de propiedad por archivo o DNS; se pierde al cambiar el host (ADR-016). La re-verificación antes de cada ejecución llega con el worker | **Fase 3** (6) |
| S | Suplantar a otro usuario de la plataforma | Autenticación del laboratorio reutilizada: argon2id, JWT corto, refresh con contención automática, MFA | 2 |
| T | Modificar los proyectos, identidades u hallazgos de otro usuario | RLS por dueño en todas las tablas del proyecto, FK compuestas con `project_id` | 1 |
| T | Contrato malicioso: bomba YAML, `$ref` a URLs o archivos, documento gigante | `safe_load` sin anclas ni alias (sin expansión posible) ni etiquetas de Python, solo `$ref` internos con ciclos acotados, 5 MB, profundidad ≤ 64 y ≤ 300 000 nodos | **Fase 4** |
| T | Inyectar configuración en el **paquete de protección** (por ejemplo, un host con `;` que rompa el `nginx.conf`) | Plantillas con valores validados por las mismas reglas que el proyecto; nunca texto libre del usuario (ADR-019) | 10 |
| R | Un usuario niega haber lanzado una ejecución contra un host | Bitácora inmutable: ejecuciones, módulos, límites, confirmaciones de riesgo y bloqueos, con el host en HMAC | 1–6 |
| I | **Fuga de las credenciales de prueba** que guardan los usuarios | AES-256-GCM con el id de la identidad como AAD, llave fuera de la BD, sufijo visible acotado (nada si el secreto es corto), nunca en respuestas ni logs, borrada en la baja de la identidad; sin saltos de línea (CRLF) | **Fase 5** (evidencia: 9) |
| I | La evidencia de un hallazgo expone tokens o datos de la API del usuario | Enmascarado de credenciales y cabeceras sensibles, truncado a 10 KB | 9 |
| I | El administrador de la plataforma ve el contenido de los proyectos | 403 para el admin en todo contenido de proyecto; solo métricas anónimas | 1, 12 |
| I | **SSRF**: usar el motor contra la red interna (la BD, metadatos de la nube) | `safe_http`: host exacto verificado, rechazo de IPs privadas, loopback, enlace local y metadatos (también mapeadas en IPv6 y NAT64), conexión fijada a la IP validada, redirecciones validadas, y ninguna otra conexión en `app/` (prueba de lint) | **Fase 3** |
| I | SSRF a través de ZAP o Nuclei, que no usan `safe_http` | Red `egress` cuya única salida es el proxy de salida con las mismas reglas | 8 |
| D | Una API del usuario lenta o con respuestas gigantes agota el worker | Tiempos de espera, tamaño máximo de respuesta leído como stream, límite de memoria del worker, ≤ 30 min por ejecución | 3, 6 |
| D | Lanzar muchas ejecuciones para saturar la plataforma o a un tercero | Una ejecución activa por proyecto (la BD lo garantiza), límites de peticiones por segundo y totales, rate limiting por usuario | 6 |
| D | **Dañar la API del usuario** con las pruebas | Solo lectura por defecto, módulos de riesgo desactivados y con confirmación, limpieza de los recursos creados | 6, 7 |
| E | El modo laboratorio activo en producción permitiría auditar sin verificar | La configuración se niega a arrancar con `KOTARO_LAB_MODE=1` y `KOTARO_ENV=production`; solo los destinos de `KOTARO_LAB_TARGETS` | **Fase 0** |
| E | La API o el worker comprometidos alteran el esquema | Sin DDL para `platform_app` ni `platform_worker`; tablas sin privilegios por defecto | **Fase 0** |
| E | El blanco del laboratorio, atacado a propósito, alcanza la BD de la plataforma | Instancia de PostgreSQL y red propias (ADR-015) | **Fase 0** |

## 3. Riesgos residuales (fase 0)

| # | Riesgo | Decisión |
|---|---|---|
| PR1 | La infraestructura común está duplicada entre el laboratorio y la plataforma | Aceptado (ADR-015); la política de parches exige revisar las dos copias |
| PR2 | Un usuario con una API verificada puede usarla como "rebote" si esa API hace peticiones a terceros | Fuera del control de Kotaro; los términos de uso y los límites por ejecución lo acotan |
