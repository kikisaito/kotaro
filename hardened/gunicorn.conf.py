"""Configuración de Gunicorn (servidor WSGI de producción).

Un solo worker con varios hilos: así el almacenamiento en memoria de
Flask-Limiter (paso 2.12) es compartido por todas las peticiones. Con más
workers haría falta Redis.
"""

import gunicorn

bind = "0.0.0.0:8000"
workers = 1
threads = 8
worker_class = "gthread"

timeout = 30
graceful_timeout = 20
# Mayor que el keepalive_timeout del upstream en Nginx (60 s): si Gunicorn
# cerrara antes una conexión inactiva, Nginx podría reutilizarla justo en ese
# instante y el cliente recibiría un 502 ("upstream prematurely closed").
# Encontrado con las pruebas de estrés a través de Nginx.
keepalive = 75

# Límites del request line y las cabeceras (mitigan peticiones abusivas;
# el límite del body lo pone Flask con MAX_CONTENT_LENGTH).
limit_request_line = 4094
limit_request_fields = 50
limit_request_field_size = 8190

# Logs en JSON a stdout (paso 2.14): los recoge Docker.
accesslog = "-"
errorlog = "-"
loglevel = "info"
# Access log: una línea JSON por petición. Solo la ruta (%(U)s), nunca la
# query string, por si alguien manda un token ahí. %(h)s es Nginx; la IP real
# viene en X-Forwarded-For.
access_log_format = (
    '{"time":"%(t)s","logger":"gunicorn.access","method":"%(m)s","path":"%(U)s",'
    '"status":%(s)s,"bytes":"%(B)s","duration_ms":%(M)s,"peer":"%(h)s",'
    '"forwarded_for":"%({x-forwarded-for}i)s","request_id":"%({x-request-id}o)s"}'
)
logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {
            "()": "pythonjsonlogger.json.JsonFormatter",
            "fmt": "%(asctime)s %(levelname)s %(name)s %(message)s",
            "rename_fields": {"asctime": "time", "levelname": "level", "name": "logger"},
        },
        "raw": {"format": "%(message)s"},
    },
    "handlers": {
        "error": {"class": "logging.StreamHandler", "formatter": "json", "stream": "ext://sys.stdout"},
        "access": {"class": "logging.StreamHandler", "formatter": "raw", "stream": "ext://sys.stdout"},
    },
    # Gunicorn mezcla este dict con el suyo por defecto, cuyo logger raíz usa
    # un handler "console" que aquí no existe: hay que definir el raíz.
    # (La app reemplaza luego el handler raíz por el suyo, también JSON.)
    "root": {"handlers": ["error"], "level": "INFO"},
    "loggers": {
        "gunicorn.error": {"handlers": ["error"], "level": "INFO", "propagate": False},
        "gunicorn.access": {"handlers": ["access"], "level": "INFO", "propagate": False},
    },
}

# La API no publica puerto: solo le llega tráfico de la red interna de Docker
# (Nginx). Por eso se acepta X-Forwarded-Proto de cualquier IP de esa red.
# La IP real del cliente la resuelve ProxyFix dentro de la app (paso 2.12).
forwarded_allow_ips = "*"

# No anunciar "gunicorn/x.y.z" en la cabecera Server (paso 2.11).
# Gunicorn deja la cabecera vacía; Nginx la oculta del todo (Fase 3).
gunicorn.SERVER = ""
