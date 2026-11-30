# Despliegue en Railway (núcleo de la plataforma)

Proyecto `kotaro` en Railway, entorno `production`. Servicios:

| Servicio | Fuente | Arranque | Para qué |
|---|---|---|---|
| `Postgres` | Plantilla oficial de Railway | — | La BD (volumen propio, SSL) |
| `db-init` | Este repo, `deploy/railway/db-init/Dockerfile` | Una vez y termina | Roles, esquemas y privilegios de `plataforma/db/01_init.sql` (idempotente) |
| `migrate` | Este repo, `plataforma/Dockerfile` (raíz `/plataforma`) | `alembic upgrade head`, termina | Migraciones, con el rol dueño |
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

## Estado actual (2026-11-30)

- API: `https://api-production-f6d0a85a.up.railway.app` (`/health/ready`).
- Frontend: `https://kotaro-ruddy.vercel.app` (Vercel, repo `kotaro-frontend`).
- **Plan gratuito de Railway**: no admite `db-init` y `migrate` a la vez que `api` y `worker`. Se
  ejecutaron una vez y se borraron. Para una migración nueva: crear `migrate` otra vez (raíz
  `/plataforma`, arranque `alembic upgrade head`, variables `DB_HOST`/`DB_PORT`/`DB_NAME` como
  referencias a `Postgres` y `DB_USER=platform_owner` con su contraseña), esperar a que termine y
  borrarlo.

| Variable de `api` | Valor |
|---|---|
| `KOTARO_ENV` | `production` (el modo laboratorio queda prohibido) |
| `DB_USER` | `platform_app` |
| `BFF_CLIENT_IP_KEY` | La misma que `KOTARO_API_CLIENT_IP_KEY` del frontend en Vercel |
| `TRUSTED_PROXY_HOPS` | `2`: el borde de Railway añade su IP a `X-Forwarded-For` |
| `PORT` | `8000` |

**Hallazgo al desplegar**: la IP firmada del BFF quedaba pisada por ProxyFix y la API registraba la
del borde de Railway para todos los usuarios (el límite de login habría sido común). Corregido y
comprobado en producción: la API registra la IP real del usuario.
