# Registro de decisiones de arquitectura (ADR)

Cada decisión de seguridad relevante, con su contexto, sus alternativas y lo que cuesta. Formato de [Michael Nygard](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions). Las amenazas que cubren están en [`amenazas.md`](../amenazas.md).

Una ADR no se edita para cambiar la decisión: se escribe una nueva que la **reemplaza** y la anterior pasa a estado "Reemplazada por ADR-NNN".

| ADR | Decisión | Estado |
|---|---|---|
| [001](001-mismo-contrato-que-vampi.md) | Comparar con VAmPI con el mismo contrato y las mismas pruebas | Aceptada |
| [002](002-postgresql-como-defensa.md) | La base de datos como segunda línea de defensa | Aceptada |
| [003](003-rls-contra-bola.md) | Row-Level Security contra BOLA | Aceptada |
| [004](004-jwt-corto-y-refresh-rotado.md) | JWT de vida corta y refresh tokens rotados con detección de reuso | Aceptada (complementada por la 014) |
| [005](005-argon2id-y-bloqueo.md) | argon2id, rate limiting y bloqueo progresivo | Aceptada |
| [006](006-bitacora-inmutable.md) | Bitácora de seguridad de solo inserción en la base de datos | Aceptada |
| [007](007-nginx-unico-punto-de-entrada.md) | Nginx como único punto de entrada, con TLS | Aceptada |
| [008](008-mfa-totp-admins.md) | MFA con TOTP, obligatorio para administradores y exigido por la BD | Aceptada |
| [009](009-respaldos-3-2-1.md) | Respaldos 3-2-1 cifrados con age y restauración verificada | Aceptada |
| [010](010-cifrado-de-aplicacion.md) | Cifrado de aplicación con AES-256-GCM para los secretos | Aceptada |
| [011](011-retencion-de-la-bitacora.md) | Retención de la bitácora: 180 días y purga controlada | Aceptada |
| [012](012-rate-limiting-en-memoria.md) | Rate limiting en memoria con un solo worker | Aceptada |
| [013](013-siem-loki-vector-alertmanager.md) | SIEM con Vector, Loki y Alertmanager, y copia externa de la bitácora | Aceptada |
| [014](014-contencion-automatica-del-reuso.md) | Contención automática ante un reuso de refresh token | Aceptada (complementa la 004) |
| [015](015-plataforma-de-auditoria.md) | Kotaro pasa a ser una plataforma de auditoría de APIs | Aceptada |
| [016](016-guardia-ssrf-y-proxy-de-salida.md) | Guardia SSRF, proxy de salida y modo laboratorio | Aceptada |
| [017](017-cola-del-motor-en-postgresql.md) | Cola del motor en PostgreSQL | Aceptada |
| [018](018-seguimiento-de-hallazgos.md) | Seguimiento de hallazgos por huella y cobertura | Aceptada |
| [019](019-paquete-de-proteccion.md) | Paquete de protección: recomendaciones, no modificaciones | Aceptada |

Plantilla: copiar cualquiera, con las secciones Contexto, Decisión, Consecuencias y Alternativas descartadas.
