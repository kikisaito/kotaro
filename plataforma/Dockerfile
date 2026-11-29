# Plataforma de auditoría de kotaro (API y worker): Flask + Gunicorn sobre Python 3.12.
#
# Etapas:
#   base     dependencias de producción y código
#   test     + dependencias de pruebas y plataforma/tests
#   runtime  imagen final de la API y del worker (la que se construye por defecto)

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# Parches de seguridad del sistema base en cada build (ISO 27002 8.8). La
# imagen oficial puede ir días por detrás; Trivy en el CI lo vigila.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

# Usuario sin privilegios: la API nunca corre como root.
# /state: latido del worker. Un volumen o tmpfs montado ahí hereda este dueño.
RUN groupadd --system --gid 10001 kotaro \
 && useradd --system --uid 10001 --gid kotaro --no-create-home --shell /usr/sbin/nologin kotaro \
 && install -d -o kotaro -g kotaro -m 0700 /state

COPY requirements.txt .
RUN pip install --root-user-action=ignore -r requirements.txt

# Solo lo necesario para correr: código, migraciones y su configuración.
COPY --chown=root:root alembic.ini gunicorn.conf.py ./
COPY --chown=root:root migrations ./migrations
COPY --chown=root:root app ./app


# --- Pruebas: docker compose --profile test run --rm tests -------------------
FROM base AS test
COPY requirements-dev.txt .
RUN pip install --root-user-action=ignore -r requirements-dev.txt
COPY --chown=root:root pyproject.toml ./
COPY --chown=root:root tests ./tests
# El runner de Nuclei también se prueba (entradas hostiles), aunque viva en su propia imagen.
COPY --chown=root:root nuclei/runner.py ./nuclei/runner.py
USER kotaro
CMD ["pytest"]


# --- Imagen final de la API (el worker usa la misma con otro comando) ---------------------------------------------------
FROM base AS runtime
USER kotaro
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:create_app()"]
