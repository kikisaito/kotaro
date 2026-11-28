# PostgreSQL 16 endurecido para kotaro (BD, BD de pruebas y BD de restauración).
#
# - Parches de Alpine en cada build: la imagen oficial puede ir días por
#   detrás (Trivy le encontró 7 vulnerabilidades HIGH con corrección).
# - Corre como postgres desde el arranque, sin root. El entrypoint oficial
#   solo usa gosu para soltar root; sin root no lo necesita, y gosu (binario
#   de Go) arrastraba 26 CVEs de la biblioteca estándar de Go. Fuera.
FROM postgres:16-alpine

RUN apk upgrade --no-cache \
 && rm -f /usr/local/bin/gosu

USER postgres
