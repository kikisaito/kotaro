# Railway: inicializa la BD de la plataforma (roles, esquemas, privilegios) sobre el
# Postgres gestionado. Corre una vez y termina; volver a desplegarlo no hace nada si
# los roles ya existen. Contexto de build: la raíz del repositorio.
FROM postgres:16-alpine
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu
COPY plataforma/db/01_init.sql /init/01_init.sql
COPY deploy/railway/db-init/init.sh /init/init.sh
USER postgres
CMD ["sh", "/init/init.sh"]
