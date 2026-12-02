"""Proxy delante de VAmPI para la demo pública de Kotaro.

- Sirve /.well-known/kotaro-verification.txt con el código de KOTARO_VERIFICATION_CODE: así el dueño
  (nosotros) demuestra a Kotaro que la API es suya, como haría cualquier usuario.
- Bloquea el depurador de Werkzeug (VAmPI corre con debug=True): /console y ?__debugger__.
- Todo lo demás va tal cual a VAmPI en 127.0.0.1:5000.

Solo biblioteca estándar (la imagen de VAmPI es python:3.11-alpine).
"""

import http.client
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = ("127.0.0.1", 5000)
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length"}
MAX_BODY = 4 * 1024 * 1024


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"{self.command} {self.path.split('?')[0][:120]} {args[1] if len(args) > 1 else ''}", flush=True)

    def _reply(self, status, body: bytes, ctype="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        path = self.path
        if path.split("?")[0] == "/.well-known/kotaro-verification.txt":
            code = os.environ.get("KOTARO_VERIFICATION_CODE", "").strip()
            return self._reply(200 if code else 404, (code or "sin código").encode())
        if path.split("?")[0].startswith("/console") or "__debugger__" in path:
            return self._reply(404, b"no")
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._reply(413, b"demasiado grande")
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        conn = http.client.HTTPConnection(*UPSTREAM, timeout=30)
        try:
            conn.request(self.command, path, body=body, headers=headers)
            r = conn.getresponse()
            data = r.read()
        except OSError:
            return self._reply(502, b"VAmPI no responde")
        finally:
            conn.close()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"proxy en :{port} -> VAmPI {UPSTREAM}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Proxy).serve_forever()
