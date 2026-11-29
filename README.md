# kotaro: Hardening de API REST

[![security](https://github.com/kikisaito/kotaro/actions/workflows/security.yml/badge.svg)](https://github.com/kikisaito/kotaro/actions/workflows/security.yml)

Comparación entre una API deliberadamente vulnerable ([VAmPI](https://github.com/erev0s/VAmPI)) y una versión endurecida propia que expone los mismos endpoints. Las mismas pruebas (Newman, k6, ZAP) corren contra ambas; solo cambia la URL base.

```
            ┌──────────────────────────┐
 Pruebas ──▶│ VAmPI vulnerable :5000   │  (SQLite interno, sin tocar)
 (Newman,   └──────────────────────────┘
  k6, ZAP)  ┌──────────┐   ┌─────────────────────┐   ┌──────────────┐
         ──▶│ Nginx    │──▶│ API endurecida      │──▶│ PostgreSQL   │
            │ :8443 TLS│   │ Flask + Gunicorn    │   │ (red interna)│
            └────┬─────┘   └─────────────────────┘   └──────┬───────┘
                 │ syslog                       bitácora    │ siem-shipper
                 ▼                                          ▼
            ┌───────────────────────────────────────────────────────┐
            │ SIEM: Vector ─▶ Loki (+ reglas) ─▶ Alertmanager       │
            │       Grafana opcional en :3000                       │
            └───────────────────────────────────────────────────────┘
```

## Requisitos

- Docker Desktop (o Docker Engine) con Docker Compose v2
- Bash y openssl (en Windows, los de Git for Windows sirven)
- Python 3 (para `scripts/gen-env.py`, `scripts/totp.py` y la demo)

## Levantar la versión endurecida

```bash
python scripts/gen-env.py     # crea .env con secretos aleatorios (o copia .env.example y edítalo)
bash nginx/gen-dev-cert.sh    # certificado TLS local (o usa mkcert)
docker compose up -d --build --wait && docker compose run --rm seed
```

La API queda en `https://localhost:8443` (certificado autofirmado: usa `curl -k`).

El usuario `admin` tiene **MFA obligatorio** (TOTP): agrega `SEED_ADMIN_TOTP_SECRET` del `.env` a tu app de autenticación, o genera el código con `python scripts/totp.py --env SEED_ADMIN_TOTP_SECRET`, y envíalo como `"totp"` en el login. Cualquier usuario puede activarlo con `POST /mfa/setup` y `POST /mfa/activate`.

```bash
curl -k https://localhost:8443/health
```

## Plataforma de auditoría (en construcción)

Kotaro está pasando a ser una plataforma para **auditar la API de cualquier persona** y entregarle recomendaciones de hardening y un paquete de protección. Plan y fases en [PLAN-plataforma.md](PLAN-plataforma.md); decisiones en los ADRs 015–019.

```bash
docker compose up -d --build --wait                  # levanta también la plataforma
curl -k https://localhost:9443/health                # gateway de la plataforma
docker compose --profile test run --rm --build platform-tests
```

**Frontend** (repo aparte, [`kikisaito/-kotaro-frontend`](https://github.com/kikisaito/-kotaro-frontend), clonado en `../kotaro-frontend`): pantallas y BFF de Next.js en el perfil `web`, publicados por el mismo gateway en `https://localhost:9444/`. El BFF llama a la API por la red interna `platformapi`; la API sigue en `:9443` para sus herramientas.

```bash
docker compose --profile web up -d --build --wait platform-web
```

Lo construido hasta ahora (la API endurecida y VAmPI) es su **laboratorio de validación**. Para que la plataforma pueda auditarlos (solo en desarrollo):

```bash
docker compose -f vulnerable/docker-compose.yml up -d
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build --wait
```

## Respaldos 3-2-1

```bash
bash scripts/gen-backup-key.sh                        # una vez: par de llaves de age
docker compose --profile backup run --rm backup       # respaldo cifrado + copia externa
bash scripts/restore-test.sh                          # restauración verificada (14 comprobaciones)
```

Respaldos cifrados con `age` (el servidor cifra con la llave pública y no puede descifrar), rol de BD de solo lectura, retención de 7 copias y una copia fuera del sitio por `rclone`. **Guarda la llave privada `backups/keys/kotaro-backup.key` fuera de este equipo.** Detalle en [docs/respaldos.md](docs/respaldos.md).

## Respuesta a incidentes

```bash
bash scripts/ir/report.sh 24                     # detección: resumen y reglas de alerta (código 2 si hay alertas)
bash scripts/ir/revoke-user.sh <usuario> 60      # contención: corta todas sus sesiones y bloquea la cuenta
bash scripts/ir/block-ip.sh <ip> "motivo"        # contención: bloquea una IP en Nginx (--remove, --list)
```

Plan, playbooks y simulacros en [docs/respuesta-incidentes.md](docs/respuesta-incidentes.md).

## SIEM

Se levanta con el resto del stack (`docker compose up`). Copia la bitácora de la BD y los logs de Nginx fuera de la BD, evalúa 11 reglas de alerta cada 15 s y vigila que nadie manipule la bitácora.

```bash
bash scripts/siem/alerts.sh                         # alertas activas, con su playbook (código 2 si hay críticas o altas)
bash scripts/siem/test-alerts.sh                    # ataques reales y comprobación de que cada alerta llega (lo corre el CI)
docker compose --profile siem-ui up -d grafana      # panel en http://127.0.0.1:3000 (admin / GRAFANA_ADMIN_PASSWORD)
```

En una BD creada antes de esta versión: `bash scripts/siem-role.sh` (crea el rol de solo lectura `kotaro_siem`). Diseño en [ADR-013](docs/adr/013-siem-loki-vector-alertmanager.md).

## Mantenimiento

```bash
bash scripts/maintenance.sh          # retenciones: bitácora > 180 días y refresh tokens vencidos (para cron diario)
```

La BD rechaza retenciones menores a 180 días y registra cada purga. Ver la [política de retención](docs/politicas.md#4-política-de-retención-de-datos).

## Pruebas automatizadas

```bash
docker compose --profile test run --rm --build tests
docker compose --profile test rm -sf db-test
```

pytest contra una BD PostgreSQL efímera con el mismo esquema: pruebas funcionales y de seguridad (BOLA, mass assignment, JWT, reuso de refresh tokens, bloqueo de login, rate limiting, cabeceras, CORS, privilegios de la BD). La cobertura mínima es del 80 %.

## Levantar la versión vulnerable (línea base)

```bash
docker compose -f vulnerable/docker-compose.yml up -d
curl http://localhost:5000/createdb
```

## Demo de ataques

```bash
python tests/demo.py
```

Lanza los mismos 8 ataques (BOLA, mass assignment, `_debug`, SQLi, enumeración, fuerza bruta y exceso de peticiones) contra las dos versiones y muestra los resultados lado a lado: **0/8 resistidos en VAmPI, 8/8 en la endurecida**.

## Auditorías: el antes y el después

```bash
bash audits/run.sh before            # VAmPI       -> audits/before/
bash audits/run.sh after             # endurecida  -> audits/after/
python audits/summarize.py --write   # -> docs/metricas.md
```

Newman (colección de seguridad, la métrica principal), k6, Semgrep, ZAP y Nuclei, con las mismas imágenes y parámetros contra las dos versiones. Resultados en [docs/metricas.md](docs/metricas.md) y [docs/hallazgos.md](docs/hallazgos.md).

## CI

[`.github/workflows/security.yml`](.github/workflows/security.yml) corre en cada push: Semgrep (falla con hallazgos ERROR), `pip-audit` (dependencias vulnerables), gitleaks (secretos en todo el historial), Trivy (imagen y Dockerfile), pytest (falla con cobertura menor al 80 %) y un job que levanta el stack completo y corre Newman, k6, Semgrep y el ZAP API scan; [`audits/check.py`](audits/check.py) lo hace fallar si alguna prueba de seguridad no pasa o hay alertas altas. Los reportes quedan como artifact del workflow.

Antes de cada commit, `pre-commit` busca secretos y claves privadas (`pip install pre-commit && pre-commit install`, una vez).

## Documentación

- [docs/reporte.md](docs/reporte.md): **el reporte final** (metodología, controles, métricas, limitaciones y trabajo futuro).
- [PLAN.md](PLAN.md): el plan paso a paso, con criterios de "hecho".
- [docs/inventario.md](docs/inventario.md): endpoints de VAmPI, riesgos verificados y contrato compartido.
- [docs/esquema.md](docs/esquema.md): esquema de la BD, roles y decisiones de diseño.
- [docs/hallazgos.md](docs/hallazgos.md): hallazgos de VAmPI mapeados a OWASP y el control que los cierra.
- [docs/metricas.md](docs/metricas.md): métricas comparadas del antes y el después.
- [docs/pruebas-estres.md](docs/pruebas-estres.md): pruebas de estrés por módulo, escenarios no esperados (entradas maliciosas, concurrencia) y resiliencia ante caídas.
- [PLAN-plataforma.md](PLAN-plataforma.md) y [docs/plataforma/amenazas.md](docs/plataforma/amenazas.md): la plataforma de auditoría y su modelo de amenazas.
- [docs/amenazas.md](docs/amenazas.md): modelo de amenazas STRIDE, con el control y la prueba de cada amenaza y los riesgos residuales.
- [docs/adr/](docs/adr/README.md): registro de decisiones de arquitectura (ADR).
- [docs/politicas.md](docs/politicas.md): políticas de acceso, parches y secretos, con roles y cómo se comprueba cada regla.
- [docs/respuesta-incidentes.md](docs/respuesta-incidentes.md): plan de respuesta a incidentes, playbooks y simulacros ensayados.
- [docs/respaldos.md](docs/respaldos.md): política y procedimiento de respaldos (3-2-1, llaves, RPO/RTO, restauración).
- [docs/cumplimiento.md](docs/cumplimiento.md): evaluación frente a OWASP, ISO/IEC 27002:2022 y el checklist de seguridad, con hoja de ruta.

## Controles implementados (OWASP API Security Top 10, 2023)

| Riesgo | Control | Dónde |
|---|---|---|
| API1 BOLA | Verificación de propiedad en la API (403 en usuarios, 404 uniforme en libros) y Row-Level Security en la BD | `routes/users.py`, `routes/books.py`, `01_init.sql` |
| API2 Autenticación rota | argon2id, JWT HS256 de 15 min con algoritmo fijo, refresh rotatorio con detección de reuso, tokens invalidados al cambiar la contraseña | `security/tokens.py`, `routes/auth.py` |
| API3 Exposición / mass assignment | `extra="forbid"` en la entrada, esquemas de salida con lista blanca, `_debug` eliminado, la API no puede escribir `role` | `schemas.py`, permisos por columna |
| API4 Consumo de recursos | Rate limiting en Nginx y en la app (5/min login por IP y por username, 100/min global), bloqueo progresivo, límite de body, paginación | `nginx.conf`, `security/ratelimit.py` |
| API5 Autorización por función | `@require_admin` con el rol leído de la BD | `security/decorators.py` |
| API8 Configuración insegura | TLS 1.2+, HSTS, CSP, CORS con lista blanca, errores JSON genéricos, sin versiones expuestas, contenedores sin root ni capacidades | `nginx.conf`, `security/headers.py`, `errors.py` |
| API8 Inyección (SQLi) | Solo ORM y consultas parametrizadas; usuario de BD sin DDL | `db.py`, `models.py` |
| API9 Inventario | Inventario documentado; `/createdb` y `_debug` no existen | `docs/inventario.md` |
