# Respaldos de kotaro (ISO 27002 8.13): pg_dump + cifrado con age + copia
# externa con rclone. Misma versión mayor de PostgreSQL que la BD (16), para
# que pg_dump y pg_restore sean compatibles.
FROM postgres:16-alpine

RUN apk upgrade --no-cache \
 && apk add --no-cache age rclone bash coreutils \
 # gosu: binario de Go de la imagen oficial, solo lo usa su entrypoint para
 # soltar root. Aquí no se usa (ENTRYPOINT vacío, USER postgres) y Trivy le
 # encuentra CVEs de la biblioteca estándar de Go: fuera.
 && rm -f /usr/local/bin/gosu

COPY --chmod=0755 backup.sh restore-test.sh /usr/local/bin/

# /data: almacenamiento del servicio "offsite". Docker inicializa el volumen
# con el dueño que tenga aquí; sin esto queda de root y postgres no escribe.
RUN mkdir -p /data && chown postgres:postgres /data

# Sin root: el usuario postgres de la imagen (uid 70).
USER postgres
WORKDIR /tmp
ENTRYPOINT []
CMD ["backup.sh"]
