# Runner de Nuclei de la plataforma (fase 8; ADR-016).
#
# Vive en la red scannernet: sin salida ni DNS externo. Nuclei solo alcanza
# la API auditada a través del proxy de salida, con el permiso de la
# ejecución en curso.
#
# Las plantillas viven en un volumen aparte, montado de solo lectura en
# /templates: en ejecución no hay actualizaciones. Para crearlo o renovarlo
# (con red, fuera de scannernet):
#
#   docker run --rm -v kotaro-nuclei:/root projectdiscovery/nuclei:v3.11.1 -ut
#   docker run --rm -v kotaro-nuclei:/v --entrypoint chmod projectdiscovery/nuclei:v3.11.1 -R a+rX /v
#
# (el runner no corre como root: las plantillas, que son públicas, deben poder leerse).
#
# Es el mismo volumen que usa audits/run.sh: las dos auditorías usan las mismas.

FROM projectdiscovery/nuclei:v3.11.1 AS nuclei

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10002 nuclei \
 && useradd --system --uid 10002 --gid nuclei --home-dir /home/nuclei --create-home --shell /usr/sbin/nologin nuclei
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --chown=root:root runner.py /srv/runner.py
USER nuclei
WORKDIR /home/nuclei
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]
CMD ["python", "/srv/runner.py"]
