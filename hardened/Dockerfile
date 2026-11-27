# API endurecida de kotaro: Flask + Gunicorn sobre Python 3.12.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# Usuario sin privilegios: la API nunca corre como root.
RUN groupadd --system --gid 10001 kotaro \
 && useradd --system --uid 10001 --gid kotaro --no-create-home --shell /usr/sbin/nologin kotaro

COPY requirements.txt .
RUN pip install --root-user-action=ignore -r requirements.txt

# Solo lo necesario para correr: código, migraciones y su configuración.
COPY --chown=root:root alembic.ini gunicorn.conf.py ./
COPY --chown=root:root migrations ./migrations
COPY --chown=root:root app ./app

USER kotaro
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:create_app()"]
