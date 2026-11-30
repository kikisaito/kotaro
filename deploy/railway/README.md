# Despliegue en Railway (núcleo de la plataforma)

Proyecto `kotaro` en Railway, entorno `production`. Servicios:

| Servicio | Fuente | Arranque | Para qué |
|---|---|---|---|
| `Postgres` | Plantilla oficial de Railway | — | La BD (volumen propio, SSL) |
| `db-init` | Este repo, `deploy/railway/db-init/Dockerfile` | Una vez y termina | Roles, esquemas y privilegios de `plataforma/db/01_init.sql` (idempotente) |
| `migrate` | Este repo, `plataforma/Dockerfile` | `alembic upgrade head`, termina | Migraciones, con el rol dueño |
| `api` | Este repo, `plataforma/Dockerfile` | La de la imagen (Gunicorn) | La API, con dominio público |
| `worker` | Este repo, `plataforma/Dockerfile` | `python -m app.worker` | El motor de las ejecuciones |

Cada servicio recibe solo su rol de BD: `migrate` el dueño, `api` `platform_app`, `worker`
`platform_worker`. La BD no tiene acceso TCP público.

**Tras cambiar el esquema** (una migración nueva): volver a desplegar `migrate` y después `api` y `worker`.

**Sin** ZAP, Nuclei, el proxy de salida ni el SIEM (el «núcleo»): los módulos propios del motor
funcionan; los de ZAP y Nuclei no aparecen.

Con el frontend en Vercel, la API usa `BFF_CLIENT_IP_KEY` (el mismo valor que
`KOTARO_API_CLIENT_IP_KEY` del frontend) para recibir la IP real del usuario: ver
`plataforma/app/security/client_ip.py`.
