"""Cabeceras de seguridad y CORS (copia de hardened/app/security/headers.py, ADR-015).

Son el respaldo de la capa principal, que está en Nginx (Fase 3): si alguien
llega a la API sin pasar por Nginx, las respuestas siguen saliendo con estas
cabeceras. Es una API JSON: no sirve HTML, scripts ni imágenes, así que la
CSP lo prohíbe todo.

HSTS no va aquí: solo tiene sentido sobre TLS, y el TLS lo termina Nginx.
"""

from __future__ import annotations

from flask import Flask
from flask_cors import CORS

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    "X-Permitted-Cross-Domain-Policies": "none",
}


def init_security_headers(app: Flask, cors_origins: tuple[str, ...]) -> None:
    @app.after_request
    def _security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if cors_origins:
            # La respuesta cambia según el Origin: ningún caché debe mezclarlas.
            response.vary.add("Origin")
        return response

    # CORS con lista blanca: solo los orígenes de CORS_ORIGINS reciben
    # Access-Control-Allow-Origin. Nunca "*" (config.py lo rechaza) y sin
    # credenciales: la API usa el header Authorization, no cookies.
    # Si la lista está vacía, no se habilita CORS para ningún origen.
    if cors_origins:
        CORS(
            app,
            origins=list(cors_origins),
            supports_credentials=False,
            # Solo responde con cabeceras CORS si la petición trae Origin.
            always_send=False,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
            expose_headers=["X-Request-ID", "Retry-After"],
            max_age=600,
        )
