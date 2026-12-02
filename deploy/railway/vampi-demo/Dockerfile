# VAmPI público para probar Kotaro en producción (demo). NO es parte de la plataforma.
#
# VAmPI es vulnerable a propósito: no guarda datos reales. Delante va proxy.py, que sirve el archivo
# de verificación de Kotaro y bloquea el depurador de Werkzeug. Borrar el servicio después de la demo.
FROM erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12

COPY proxy.py start.sh /kotaro/
ENTRYPOINT ["sh", "/kotaro/start.sh"]
