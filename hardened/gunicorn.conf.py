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
keepalive = 5

# Límites del request line y las cabeceras (mitigan peticiones abusivas;
# el límite del body lo pone Flask con MAX_CONTENT_LENGTH).
limit_request_line = 4094
limit_request_fields = 50
limit_request_field_size = 8190

# Logs a stdout/stderr: los recoge Docker.
accesslog = "-"
errorlog = "-"
loglevel = "info"

# La API no publica puerto: solo le llega tráfico de la red interna de Docker
# (Nginx). Por eso se acepta X-Forwarded-Proto de cualquier IP de esa red.
# La IP real del cliente la resuelve ProxyFix dentro de la app (paso 2.12).
forwarded_allow_ips = "*"

# No anunciar "gunicorn/x.y.z" en la cabecera Server (paso 2.11).
# Gunicorn deja la cabecera vacía; Nginx la oculta del todo (Fase 3).
gunicorn.SERVER = ""
